import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import path from 'node:path'

export function summarize({registrations,keys,errors}) {
  const complete = !errors.some(e => e.split('/')[2] === 'Uninstall' || e === 'REGISTRY_UNAVAILABLE')
  const unique = rows => [...new Map(rows.map(row => [row.view + row.path.toLowerCase(),row])).values()]
  return {
    installation: {
      status: registrations.length ? 'registered' : complete ? 'not_detected' : 'unknown',
      complete, registrations:unique(registrations)
    },
    registry:{keys:unique(keys),errors}
  }
}

export function lookup(app) {
  try {
    const exe = path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe')
    const script = readFileSync(new URL('./registry.ps1',import.meta.url),'utf8')
    const result = spawnSync(exe,['-NoProfile','-NonInteractive','-Command',script],{
      encoding:'utf8',timeout:15000,windowsHide:true,env:{...process.env,REMOVE_ANYTHING_QUERY:app}
    })
    if (result.status === 0) return summarize(JSON.parse(result.stdout))
  } catch {}
  return summarize({registrations:[],keys:[],errors:['REGISTRY_UNAVAILABLE']})
}

