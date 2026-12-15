import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

test('scan, quarantine, restore and purge in isolated profile', t => {
  const home = fs.mkdtempSync(path.resolve('test-profile-'))
  t.after(()=>fs.rmSync(home,{recursive:true}))
  const root = path.join(home,'Local')
  const app = '샘플 App'
  const vendor = path.join(root,'Example Vendor')
  const dir = path.join(vendor,app)
  const file = path.join(dir,'settings')
  fs.mkdirSync(dir,{recursive:true})
  fs.mkdirSync(dir+' Pro')
  fs.writeFileSync(path.join(root,'Direct.log'),'test')
  fs.writeFileSync(file,'abc')
  function run(...args) {
    const result = spawnSync(process.execPath,['cli.js',...args],{encoding:'utf8',
      env:{...process.env,APPDATA:path.join(home,'Roaming'),LOCALAPPDATA:root,USERPROFILE:home}})
    const data = JSON.parse(result.stdout)
    assert.equal(result.status === 0,data.ok)
    return data
  }
  assert.equal(run('scan','Direct').candidates[0].bytes,4)
  const scan = ()=>run('scan',app).candidates
  assert.equal(scan().length,1)
  const first = scan()[0]
  assert.equal(first.vendor,'Example Vendor')
  assert.equal(first.bytes,3)
  const move = id=>run('quarantine',app,id,'--apply')
  assert.equal(run('quarantine',app,first.id).dryRun,true)
  fs.appendFileSync(file,'d')
  assert.equal(move(first.id).error.code,'STALE_CANDIDATE')
  const {receipt} = move(scan()[0].id)
  assert.ok(receipt)
  assert.equal(fs.existsSync(dir),false)
  assert.equal(run('list').items[0].receipt,receipt)
  assert.equal(run('restore',receipt).dryRun,true)
  fs.mkdirSync(dir)
  assert.equal(run('restore',receipt,'--apply').error.code,'CONFLICT')
  fs.rmdirSync(dir)
  assert.ok(run('restore',receipt,'--apply').ok)
  assert.equal(fs.readFileSync(file,'utf8'),'abcd')
  const second = move(scan()[0].id)
  const purge = ['purge',second.receipt]
  const {preview} = run(...purge)
  assert.equal(run(...purge,'--apply').error.code,'CONFIRM_REQUIRED')
  assert.ok(run(...purge,'--apply','--confirm',preview.id).ok)
  assert.equal(fs.existsSync(second.destination),false)
  assert.ok(fs.existsSync(dir+' Pro'))
  fs.mkdirSync(dir)
  fs.symlinkSync(dir+' Pro',path.join(dir,'link'),'junction')
  assert.equal(run('scan',app).skipped[0].code,'UNSAFE_ENTRY')
  assert.equal(run('scan','..').ok,false)
})

import { summarize } from './registry.js'

test('registration states and independent registry search errors', () => {
  const status = (errors,registrations=[]) => summarize({errors,registrations,keys:[]}).installation.status
  assert.equal(status([]),'not_detected')
  assert.equal(status(['CurrentUser/Registry32/Software/Uninstall']),'not_detected')
  assert.equal(status(['CurrentUser/Registry32/Uninstall']),'unknown')
  assert.equal(status(['REGISTRY_UNAVAILABLE']),'unknown')
  assert.equal(status([],[{path:'mock',view:'Registry64'}]),'registered')
})
