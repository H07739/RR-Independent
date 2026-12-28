'use strict';

// Only DELETE release records in this repository. Never remove tags, individual
// files, or releases that may include unrelated uploads.
const repo = {owner: 'H07739', repo: 'RR-Independent'};
const fullName = repo.owner + '/' + repo.repo;
const tagPattern = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?$/;
const canonical = /^RR-Independent-(\d+\.\d+(?:\.\d+)?)\.apk$/;
const validId = id => Number.isSafeInteger(id) && id > 0;

function version(tag) {
  const m = typeof tag === 'string' && tagPattern.exec(tag);
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3] || 0)];
  return parts.every(Number.isSafeInteger) ? parts : null;
}
function compare(a, b) {
  return a[0] - b[0] || a[1] - b[1] || a[2] - b[2];
}
function published(releases) {
  if (!Array.isArray(releases)) return null;
  const versions = new Set(), ids = new Set(), list = [];
  for (const release of releases) {
    if (release?.draft === true) continue;
    if (release?.draft !== false || typeof release.tag_name !== 'string') return null;
    const v = version(release.tag_name);
    if (!v) {
      // A numeric-looking tag with ambiguous padding or an out-of-range
      // component cannot safely be treated as unrelated.
      if (/^v?\d+\.\d+(?:\.\d+)?$/i.test(release.tag_name)) return null;
      continue;
    }
    const time = Date.parse(release.published_at);
    if (!validId(release.id) || typeof release.published_at !== 'string' || !Number.isFinite(time) ||
        versions.has(v.join('.')) || ids.has(release.id)) return null;
    versions.add(v.join('.'));
    ids.add(release.id);
    list.push({release, v, time});
  }
  // listReleases also includes prereleases. An empty or broken newer release
  // must block cleanup until its upload completes, even on scheduled runs.
  list.sort((a, b) => compare(b.v, a.v));
  return list;
}
function compatible(release, assets, keeper) {
  if (!Array.isArray(assets) || !assets.length || (!keeper && assets.length !== 1)) return null;
  if (assets.some(a => !validId(a?.id) || typeof a.name !== 'string')) return null;
  const apks = assets.filter(a => /\.apk$/i.test(a.name));
  if (apks.length !== 1) return null;
  const a = apks[0];
  if (!/^[^/\\\x00-\x1f]+\.apk$/i.test(a.name) || a.state !== 'uploaded' ||
      !Number.isSafeInteger(a.size) || a.size < 1024 * 1024 ||
      typeof a.digest !== 'string' || !/^sha256:[a-f0-9]{64}$/i.test(a.digest)) return null;
  const m = canonical.exec(a.name);
  if (m) {
    if (m[1] !== release.tag_name.replace(/^v/, '')) return null;
  } else if (!keeper || /^RR-Independent-v?\d+\./i.test(a.name)) return null;
  // Reject an explicit, contradictory release version even when the file fits.
  for (const match of (release.name || '').matchAll(/\bv?\d+\.\d+(?:\.\d+)?\b/g)) {
    const v = version(match[0]);
    if (!v || compare(v, version(release.tag_name))) return null;
  }
  return a;
}
function identity(release, asset) {
  return JSON.stringify([release.id, release.tag_name, release.published_at,
    release.updated_at, release.name, release.prerelease, release.immutable,
    asset.id, asset.name, asset.size, asset.digest, asset.updated_at]);
}

module.exports = async function prune({github, context, core, dryRun = false, expectedAssetId}) {
  const result = {status: 'skipped', latest: null, planned: [], deleted: []};
  const skip = reason => {
    core.info('APK cleanup stopped. ' + reason);
    return result;
  };
  const event = context.eventName, payload = context.payload;
  if (context.repo?.owner !== repo.owner || context.repo?.repo !== repo.repo ||
      payload?.repository?.private !== false || payload.repository.full_name !== fullName ||
      typeof dryRun !== 'boolean') return skip('Unexpected repository or inputs.');
  if (event === 'release') {
    if (payload.action !== 'published' || !validId(payload.release?.id) ||
        !version(payload.release.tag_name) || payload.release.draft !== false)
      return skip('Expected a published numeric release.');
  } else if (!['workflow_dispatch', 'schedule'].includes(event)) {
    return skip('Unsupported event.');
  }
  if (typeof expectedAssetId === 'string' && /^[1-9]\d*$/.test(expectedAssetId))
    expectedAssetId = Number(expectedAssetId);
  if (expectedAssetId !== undefined && !validId(expectedAssetId))
    return skip('Invalid expected APK id.');

  const api = github.rest.repos;
  const inventory = async () => published(await github.paginate(api.listReleases, {...repo, per_page: 100}));
  const inspect = async (release, keeper) => {
    const assets = await github.paginate(api.listReleaseAssets,
      {...repo, release_id: release.id, per_page: 100});
    const apk = compatible(release, assets, keeper);
    if (!apk) return null;
    // Compare the expanded release with the separately paginated asset list.
    // Disagreement can mean an upload was replaced while this run was active.
    if (release.assets !== undefined) {
      const embedded = compatible(release, release.assets, keeper);
      if (!embedded || identity(release, embedded) !== identity(release, apk)) return null;
    }
    return apk;
  };

  const all = await inventory();
  if (!all?.length) return skip('No unambiguous published version.');
  const [top, ...older] = all, latest = top.release;
  if (event === 'release' && (payload.release.id !== latest.id ||
      payload.release.tag_name !== latest.tag_name)) return skip('Stale release event.');
  if (older.some(r => r.time >= top.time)) return skip('Publication order is ambiguous.');
  const apk = await inspect(latest, true);
  if (!apk || (expectedAssetId !== undefined && expectedAssetId !== apk.id))
    return skip('Newest APK is missing, invalid or changed.');
  result.latest = latest.tag_name;
  const keep = identity(latest, apk), plan = [], ids = new Set([apk.id]);
  for (const {release} of older.reverse()) {
    if (release.immutable || compare(version(release.tag_name), top.v) >= 0) continue;
    const asset = await inspect(release, false);
    if (!asset) continue;
    if (ids.has(asset.id)) return skip('Repeated APK id.');
    ids.add(asset.id);
    plan.push({release, signature: identity(release, asset)});
  }
  result.planned = plan.map(item => item.release.tag_name);
  core.info('Keeping ' + result.latest + '. Eligible older releases: ' +
    (result.planned.join(', ') || 'none'));
  if (dryRun) return {...result, status: 'dry-run', asset: Object.freeze({...apk})};

  for (const {release, signature} of plan) {
    // Recheck before every deletion. A later run can finish interrupted work.
    // GitHub does not offer an atomic compare-and-delete across releases.
    const current = await inventory();
    const head = current?.[0]?.release;
    if (head?.id !== latest.id || current.slice(1).some(r => r.time >= top.time))
      return skip('Release inventory changed.');
    const currentApk = await inspect(head, true);
    if (!currentApk || identity(head, currentApk) !== keep)
      return skip('Newest APK changed during cleanup.');
    const target = current.find(r => r.release.id === release.id)?.release;
    const targetApk = target && await inspect(target, false);
    if (!targetApk || identity(target, targetApk) !== signature)
      return skip('An older release changed during cleanup.');
    await api.deleteRelease({...repo, release_id: release.id});
    result.deleted.push(release.tag_name);
    core.info('Deleted release ' + release.tag_name + '. Tag retained.');
  }
  return {...result, status: 'ok'};
};
