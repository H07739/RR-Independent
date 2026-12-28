'use strict';

// Read-only check shared by the release workflow and local APK smoke tests.
// Usage: node tools/updates/verify.cjs <file.apk> <vX.Y[.Z]> [sha256:...]
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const os = require('node:os');
const {createHash} = require('node:crypto');
const {execFileSync} = require('node:child_process');
const {Transform} = require('node:stream');
const {pipeline} = require('node:stream/promises');
const prune = require('./prune.cjs');

const packageName = 'io.rr.independent';
const certificate = 'ca7686fe58443482c317aabb332e68575ee3f70ed2189fa5969015353168128d';
const maxSize = 256 * 1024 * 1024;
const minSize = 1024 * 1024;
const releaseRoot = 'https://github.com/H07739/RR-Independent/releases/download/';
const cdn = new Set(['release-assets.githubusercontent.com','objects.githubusercontent.com']);
const tagPattern = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?$/;
const exe = process.platform === 'win32' ? '.exe' : '';

function requireValid(condition, message) {
  if (!condition) throw new Error(message);
}
function checkSize(bytes) {
  requireValid(Number.isSafeInteger(bytes) && bytes >= minSize && bytes <= maxSize,
    'APK size outside 1 to 256 MiB.');
}
function sdkTools() {
  const available = dir => fs.existsSync(path.join(dir, 'aapt' + exe)) &&
    fs.existsSync(path.join(dir, 'lib', 'apksigner.jar'));
  const base = process.env.ANDROID_TOOLS || process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT;
  requireValid(base, 'Set ANDROID_TOOLS to Android Build Tools or ANDROID_HOME to the SDK.');
  if (available(base)) return path.resolve(base);
  const builds = path.join(base, 'build-tools');
  if (!process.env.ANDROID_TOOLS && fs.existsSync(builds)) {
    const latest = fs.readdirSync(builds).filter(name => /^\d+\.\d+\.\d+$/.test(name))
      .sort((a,b) => b.localeCompare(a,'en',{numeric:true}))
      .map(name => path.join(builds,name)).find(available);
    if (latest) return path.resolve(latest);
  }
  throw new Error('Android Build Tools must include aapt and lib/apksigner.jar.');
}
function run(binary, args, label) {
  try {
    return execFileSync(binary, args, {encoding:'utf8', shell:false, windowsHide:true,
      stdio:['ignore','pipe','pipe'], maxBuffer:2*1024*1024, timeout:120000});
  } catch {
    // Do not emit arbitrary manifest strings or command text into workflow logs.
    throw new Error(label + ' failed.');
  }
}
async function validate(file, tag, expectedDigest, expectedSize) {
  requireValid(typeof tag === 'string' && tagPattern.test(tag), 'Invalid release tag.');
  const version = tag.replace(/^v/,'');
  const stat = await fsp.stat(file);
  requireValid(stat.isFile(), 'Expected a local APK.');
  checkSize(stat.size);
  if (expectedSize !== undefined) requireValid(stat.size === expectedSize, 'APK size mismatch.');
  const hash = createHash('sha256');
  for await (const bytes of fs.createReadStream(file)) hash.update(bytes);
  const digest = 'sha256:' + hash.digest('hex');
  if (expectedDigest !== undefined)
    requireValid(digest === expectedDigest.toLowerCase(), 'APK SHA-256 mismatch.');

  const sdk = sdkTools();
  const java = process.env.JAVA_HOME ? path.join(process.env.JAVA_HOME,'bin','java'+exe) : 'java';
  const certs = run(java, ['-jar',path.join(sdk,'lib','apksigner.jar'),
    'verify','--verbose','--print-certs',file], 'apksigner verification');
  const fingerprints = [...certs.matchAll(/^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})\r?$/gim)];
  requireValid(/^Number of signers: 1\r?$/m.test(certs) && fingerprints.length === 1 &&
    fingerprints[0][1].toLowerCase() === certificate, 'APK signing certificate mismatch.');
  const info = run(path.join(sdk,'aapt'+exe), ['dump','badging',file], 'aapt badging');
  const packages = info.split(/\r?\n/).filter(v => v.startsWith('package:'));
  const pkg = packages.length === 1 &&
    /^package: name='([^']+)' versionCode='([1-9]\d*)' versionName='([^']+)'(?: |$)/.exec(packages[0]);
  requireValid(pkg && pkg[1] === packageName && Number.isSafeInteger(Number(pkg[2])),
    'APK package name or versionCode mismatch.');
  requireValid(pkg[3] === version, 'APK versionName does not match the release tag.');
  requireValid(/^native-code:\s*'arm64-v8a'[ \t]*\r?$/m.test(info), 'APK ABI mismatch.');
  return {packageName,versionName:version,versionCode:Number(pkg[2]),abi:'arm64-v8a',
    certificate, size:stat.size, digest};
}

async function download(file, tag, asset) {
  checkSize(asset.size);
  requireValid(/^sha256:[0-9a-f]{64}$/i.test(asset.digest), 'Missing GitHub SHA-256 digest.');
  const address = releaseRoot + encodeURIComponent(tag) + '/' + encodeURIComponent(asset.name);
  const advertised = new URL(asset.browser_download_url);
  requireValid(advertised.origin === 'https://github.com' && !advertised.username &&
    !advertised.password && !advertised.search && !advertised.hash &&
    decodeURIComponent(advertised.pathname) === decodeURIComponent(new URL(address).pathname),
    'Unexpected public release URL.');
  let url = new URL(address);
  const signal = AbortSignal.timeout(180000);
  for (let hop = 0; hop < 3; hop++) {
    // No Octokit request, authorization header or repository secret on this path.
    const response = await fetch(url, {signal,redirect:'manual',credentials:'omit',
      headers:{Accept:'application/octet-stream','Accept-Encoding':'identity'}});
    if ([301,302,303,307,308].includes(response.status)) {
      await response.body?.cancel();
      const next = response.headers.get('location');
      requireValid(next, 'Missing public download redirect.');
      url = new URL(next, url);
      requireValid(url.protocol === 'https:' && !url.username && !url.password &&
        !url.port && cdn.has(url.hostname), 'Unsafe public download redirect.');
      continue;
    }
    requireValid(response.status === 200 && response.body, 'Public APK download failed.');
    const length = response.headers.get('content-length');
    if (length !== null) requireValid(Number(length) === asset.size, 'Download length mismatch.');
    let received = 0;
    const bounded = new Transform({transform(chunk, encoding, done) {
      received += chunk.length;
      if (received > asset.size) return done(new Error('Download exceeded published size.'));
      done(null, chunk);
    }});
    await pipeline(response.body, bounded, fs.createWriteStream(file,{flags:'wx',mode:0o600}), {signal});
    requireValid(received === asset.size, 'Incomplete APK download.');
    return;
  }
  throw new Error('Too many public download redirects.');
}

module.exports = async function verify({github,context,core,onVerified}) {
  // The dry run is also the single source of release ordering and eligibility.
  const inspect = expectedAssetId => prune({github,context,core,dryRun:true,expectedAssetId});
  const plan = await inspect();
  if (plan.status !== 'dry-run' || !plan.asset) return null;
  if (context.eventName === 'schedule' && plan.planned.length === 0) {
    core.info('No older APK release is eligible. Skipping the scheduled download.');
    return null;
  }
  const {latest:tag,asset} = plan;
  const temp = await fsp.mkdtemp(path.join(os.tmpdir(),'rr-verify-'));
  const file = path.join(temp,'release.apk');
  let checked;
  try {
    await download(file,tag,asset);
    checked = await validate(file,tag,asset.digest,asset.size);
  } finally {
    await fsp.rm(file,{force:true});
    await fsp.rmdir(temp);
  }
  const current = await inspect(asset.id);
  requireValid(current.status === 'dry-run' && current.latest === tag &&
    current.asset?.id === asset.id && current.asset.digest === asset.digest &&
    current.asset.name === asset.name && current.asset.size === asset.size &&
    current.asset.browser_download_url === asset.browser_download_url,
    'Release changed during APK verification.');
  core.info('Verified public APK ' + tag + ', asset ' + asset.id + '.');
  if (onVerified) await onVerified({tag,asset:{...asset},code:checked.versionCode});
  return asset.id;
};

if (require.main === module) {
  const [file,tag,digest] = process.argv.slice(2);
  if (!file || !tag || process.argv.length > 5) {
    console.error('Usage: node verify.cjs <file.apk> <vX.Y[.Z]> [sha256:...]');
    process.exitCode = 2;
  } else {
    validate(path.resolve(file),tag,digest).then(result => console.log(JSON.stringify(result)))
      .catch(error => {console.error(error.message);process.exitCode=1;});
  }
}
