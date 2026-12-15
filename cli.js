#!/usr/bin/env node
import { lookup } from './registry.js'
import fs from 'node:fs'
import path from 'node:path'
import { createHash, randomUUID } from 'node:crypto'
import { parseArgs } from 'node:util'

const help = {
  usage: [
    'remove-anything scan <app>',
    'remove-anything quarantine <app> <candidate-id> [--apply]',
    'remove-anything list',
    'remove-anything restore <receipt> [--apply]',
    'remove-anything purge <receipt> [--apply --confirm <preview-id>]'
  ],
  output: 'JSON. Exit 0 success, 1 operation failed, 2 invalid arguments.',
  scope: 'AppData and one vendor level. Read-only Windows Software and Uninstall checks. Verify ownership.',
  safety: 'Moves preview by default. One item per operation. Quarantine retains disk usage.'
}
function requireThat(ok, code, message) {
  if (!ok) throw Object.assign(new Error(message), {code})
}

const vault = '.remove-anything-quarantine'
function roots() {
  const { APPDATA, LOCALAPPDATA, USERPROFILE } = process.env
  const dirs = [APPDATA, LOCALAPPDATA,
    USERPROFILE && path.join(USERPROFILE, 'AppData', 'LocalLow'),
    LOCALAPPDATA && path.join(LOCALAPPDATA, 'Temp')]
  const found = new Set()
  for (const dir of dirs) {
    if (!dir || !path.isAbsolute(dir)) continue
    const stat = fs.lstatSync(dir, {throwIfNoEntry:false})
    if (!stat?.isDirectory() || stat.isSymbolicLink()) continue
    const real = fs.realpathSync.native(dir)
    if (real !== path.parse(real).root) found.add(real)
  }
  requireThat(found.size, 'NO_ROOTS', 'No application data directories available')
  return [...found]
}

function inspect(file) {
  const hash = createHash('sha256')
  let bytes = 0, files = 0
  function walk(current) {
    const s = fs.lstatSync(current, {bigint:true})
    requireThat(!s.isSymbolicLink() && (s.isDirectory() || s.isFile()),
      'UNSAFE_ENTRY', 'Link or special file in candidate')
    hash.update(JSON.stringify([current, String(s.dev), String(s.ino), String(s.mtimeNs), String(s.size)]))
    if (s.isDirectory()) {
      for (const child of fs.readdirSync(current).sort()) {
        requireThat(child.toLowerCase() !== vault,'CONTAINS_VAULT','Contains quarantined items')
        walk(path.join(current, child))
      }
    } else {
      bytes += Number(s.size)
      files++
    }
  }
  walk(file)
  return {id:hash.digest('hex').slice(0,24), path:file, bytes, files}
}

const excluded = new Set([vault,'temp','packages','programs','microsoft','windows','application data','connecteddevicesplatform','virtualstore'])

function* locations(searched, skipped) {
  for (const root of searched) {
    yield {root}
    if (path.basename(root).toLowerCase() === 'temp') continue
    for (const vendor of fs.readdirSync(root)) {
      if (excluded.has(vendor.toLowerCase())) continue
      const sub = path.join(root,vendor)
      try {
        const stat = fs.lstatSync(sub)
        if (stat.isDirectory() && !stat.isSymbolicLink()) yield {root:sub,vendor}
      } catch (e) {
        if (!skipped) throw e
        skipped.push({path:sub,code:e.code})
      }
    }
  }
}

function scan(app) {
  requireThat(app.trim() === app && /[\p{L}\p{N}]/u.test(app) && !/[\\/:*?"<>|]/.test(app),
    'USAGE', 'Provide a single application name')
  const searched = roots(), candidates = [], skipped = []
  const target = app.toLowerCase()
  for (const {root,vendor} of locations(searched,skipped)) {
    let names
    try { names = fs.readdirSync(root) } catch (e) {
      skipped.push({path:root,code:e.code})
      continue
    }
    for (const name of names) {
      const lower = name.toLowerCase()
      if (excluded.has(lower)) continue
      const exact = lower === target
      if (!exact && !['.log','.ini','.json','.cfg','.tmp','.bak'].some(ext => lower === target + ext)) continue
      const file = path.join(root,name)
      try {
        const stat = fs.lstatSync(file)
        if (!exact && stat.isDirectory()) continue
        candidates.push({...inspect(file), vendor, type:stat.isDirectory()?'directory':'file', match:exact?'name':'filename'})
      } catch (e) {
        skipped.push({path:file, code:e.code || 'INSPECTION_FAILED'})
      }
    }
  }
  return {app, ...lookup(app), searched, candidates, skipped}
}

function directory(dir, create=false) {
  if (create && !fs.existsSync(dir)) fs.mkdirSync(dir,{mode:0o700})
  const stat = fs.lstatSync(dir,{throwIfNoEntry:false})
  if (!stat) return false
  requireThat(stat.isDirectory() && !stat.isSymbolicLink(),'UNSAFE_DIRECTORY',dir)
  return true
}

function list() {
  const items = []
  for (const {root} of locations(roots())) {
    const base = path.join(root,vault)
    if (!directory(base)) continue
    for (const receipt of fs.readdirSync(base)) {
      if (!/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(receipt)) continue
      const dir = path.join(base,receipt)
      if (!directory(dir)) continue
      const names = fs.readdirSync(dir)
      if (!names.length) continue
      requireThat(names.length === 1,'INVALID_RECEIPT',dir)
      items.push({receipt, source:path.join(dir,names[0]), destination:path.join(root,names[0])})
    }
  }
  return items
}

function run() {
  const {positionals:args,values} = parseArgs({allowPositionals:true,
    options:{apply:{type:'boolean'},confirm:{type:'string'},help:{type:'boolean',short:'h'}}})
  const [command,arg,id] = args
  const apply = !!values.apply
  requireThat(values.confirm === undefined || (command === 'purge' && apply),'USAGE','Unexpected --confirm')
  if (values.help || (!args.length && !apply) || command === 'help') return help
  if (command === 'scan' && args.length === 2 && !apply) return scan(arg)
  if (command === 'list' && args.length === 1 && !apply) return {items:list()}
  if (command === 'quarantine' && args.length === 3) {
    const {installation,candidates} = scan(arg)
    const candidate = candidates.find(item => item.id === id)
    requireThat(candidate,'STALE_CANDIDATE','Missing or changed candidate. Scan again.')
    const source = candidate.path
    const base = path.join(path.dirname(source),vault)
    if (!apply) return {dryRun:true,installation,candidate,quarantineDirectory:base}
    requireThat(installation.status !== 'registered','APP_REGISTERED','Matching Windows uninstall registration found')
    requireThat(installation.status !== 'unknown','INSTALLATION_UNKNOWN','Cannot verify uninstall registrations')
    directory(base,true)
    const receipt = randomUUID()
    const dir = path.join(base,receipt)
    fs.mkdirSync(dir,{mode:0o700})
    const destination = path.join(dir,path.basename(source))
    try {
      requireThat(inspect(source).id === id,'STALE_CANDIDATE','Candidate changed')
      fs.renameSync(source,destination)
    } catch (e) {
      try { fs.rmdirSync(dir) } catch {}
      throw e
    }
    return {dryRun:false,receipt,source,destination}
  }
  if (['restore','purge'].includes(command) && args.length === 2) {
    const matches = list().filter(item => item.receipt === arg)
    requireThat(matches.length === 1,'UNKNOWN_RECEIPT','Expected one matching receipt')
    const item = matches[0]
    const preview = inspect(item.source)
    if (command === 'purge') {
      if (apply) {
        requireThat(values.confirm === preview.id,'CONFIRM_REQUIRED','Preview purge and supply its current preview.id')
        fs.rmSync(item.source,{recursive:true})
        try { fs.rmdirSync(path.dirname(item.source)) } catch {}
      }
      return {dryRun:!apply,permanent:true,receipt:arg,preview}
    }
    requireThat(!fs.lstatSync(item.destination,{throwIfNoEntry:false}),'CONFLICT','Original path is occupied')
    if (apply) {
      fs.renameSync(item.source,item.destination)
      try { fs.rmdirSync(path.dirname(item.source)) } catch {}
    }
    return {dryRun:!apply,...item}
  }
  throw Object.assign(new Error('See --help'),{code:'USAGE'})
}

try {
  console.log(JSON.stringify({ok:true,...run()},null,2))
} catch (error) {
  const code = error.code || 'ERROR'
  process.exitCode = code === 'USAGE' || code.startsWith('ERR_PARSE_ARGS') ? 2 : 1
  console.log(JSON.stringify({ok:false,error:{code,message:error.message}},null,2))
}
