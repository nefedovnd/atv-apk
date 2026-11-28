import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { tmpdir } from 'node:os';

// The input descriptor holds release-specific provenance and the owner's decision.
const [descriptorPath, apkPath, mode] = process.argv.slice(2);
if (!apkPath || (mode && mode !== '--publish')) throw Error('Usage: node publish.mjs descriptor.json app.apk [--publish]');
const input = JSON.parse(readFileSync(descriptorPath, 'utf8'));
const { id, packageName, sourceUrl, changes, permission, repository } = input;
if (!/^[a-z0-9][a-z0-9-]*$/.test(id) || !/^[\w.-]+\/[\w.-]+$/.test(repository) ||
    new URL(sourceUrl).protocol !== 'https:' || !changes?.trim()) throw Error('Check id, repository, changes and sourceUrl');
const file = resolve(apkPath);
const name = basename(file);
if (!/^[\w.-]+\.apk$/i.test(name)) throw Error('Use an ASCII APK filename with letters, numbers, dots, underscores or hyphens');
const run = (cmd, args) => execFileSync(cmd, args, {encoding:'utf8', maxBuffer:16*1024*1024});
const gh = (...args) => run('gh', args);
const badging = run(process.env.AAPT || 'aapt', ['dump','badging',file]);
const header = badging.match(/^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'/m);
if (!header || header[1] !== packageName) throw Error('Unexpected package name');
const versionCode = Number(header[2]);
const verifyArgs = ['verify','--verbose','--print-certs',file];
const report = process.env.APKSIGNER_JAR ? run(process.env.JAVA || 'java',['-jar',process.env.APKSIGNER_JAR,...verifyArgs]) : run('apksigner',verifyArgs);
const certificates = [...report.matchAll(/^Signer #\d+ certificate SHA-256 digest: ([a-f0-9]{64})/gm)].map(m=>m[1]).sort();
if (!certificates.length) throw Error('Missing certificate');
const bytes = readFileSync(file);
const sha256 = createHash('sha256').update(bytes).digest('hex');
const tmp = mkdtempSync(join(tmpdir(),'atv-release-'));
const tag = id+'/'+versionCode;
const manifest = {
  id, name: badging.match(/^application: label='([^']*)'/m)?.[1] || id, packageName,
  source:{type:'hosted',repository,file:name,referencePage:sourceUrl,redistributionPermission:permission},
  apk:{version:header[3],versionCode,minSdk:Number(badging.match(/^sdkVersion:'(\d+)'/m)?.[1] || 1),
    nativeAbis:[...(badging.match(/^native-code: (.*)/m)?.[1] || '').matchAll(/'([^']+)'/g)].map(m=>m[1]),
    size:bytes.length,sha256,certificateSha256:certificates[0],certificates,tvLauncher:badging.includes('leanback-launchable-activity:')}
};
console.log(JSON.stringify(manifest,null,2));
if (!mode) process.exit(0);
if (!permission?.statement?.trim() || permission.sha256 !== sha256) throw Error('Record the confirmed redistribution permission for this SHA-256');
const releases = JSON.parse(gh('api','--paginate','--slurp','repos/'+repository+'/releases?per_page=100')).flat();
const previous = releases.filter(r=>!r.draft && r.tag_name.startsWith(id+'/')).sort((a,b)=>Number(b.tag_name.split('/')[1])-Number(a.tag_name.split('/')[1]))[0];
if (previous) {
  const asset = previous.assets.find(a=>a.name==='manifest.json');
  if (!asset) throw Error('Missing baseline manifest');
  const earlier = JSON.parse(gh('api','-H','Accept: application/octet-stream','repos/'+repository+'/releases/assets/'+asset.id));
  const baseline = earlier.apk.certificates || [earlier.apk.certificateSha256];
  if (earlier.packageName!==packageName || JSON.stringify(baseline.sort())!==JSON.stringify(certificates)) throw Error('Package or signing certificate changed. Review required.');
  if (versionCode===earlier.apk.versionCode && sha256===earlier.apk.sha256) {console.log(previous.html_url);process.exit(0)}
  if (versionCode<=earlier.apk.versionCode) throw Error('Version code must increase');
}
const manifestPath=join(tmp,'manifest.json'), sums=join(tmp,'SHA256SUMS.txt'), notes=join(tmp,'notes.md');
writeFileSync(manifestPath,JSON.stringify(manifest,null,2)+'\n');
writeFileSync(sums,sha256+'  '+name+'\n');
writeFileSync(notes,[changes,sourceUrl,permission.statement,'SHA-256: '+sha256].join('\n\n'));
const draft=releases.find(r=>r.tag_name===tag && r.draft);
if (!draft) gh('release','create',tag,'--repo',repository,'--draft','--title',manifest.name+' '+header[3],'--notes-file',notes);
const getAssets=()=>JSON.parse(gh('release','view',tag,'--repo',repository,'--json','assets')).assets;
for (const f of [file,manifestPath,sums]) {
  const existing=getAssets().find(a=>a.name===basename(f));
  const expected='sha256:'+createHash('sha256').update(readFileSync(f)).digest('hex');
  if (!existing) gh('release','upload',tag,f,'--repo',repository);
  if (getAssets().find(a=>a.name===basename(f))?.digest!==expected) throw Error('Draft asset mismatch: '+basename(f));
}
const expectedNames=[name,'manifest.json','SHA256SUMS.txt'].sort();
if (JSON.stringify(getAssets().map(a=>a.name).sort())!==JSON.stringify(expectedNames)) throw Error('Unexpected files in draft');
gh('release','edit',tag,'--repo',repository,'--notes-file',notes,'--draft=false');
console.log('Published '+tag);
