'use strict';

const verify = require('./verify.cjs');
const prune = require('./prune.cjs');

// Only a validated, publicly downloadable, higher-version APK may replace the
// last known good feed and make an older APK eligible for deletion.
async function refresh({github,context,core},{tag,asset,code}) {
  const repo = context.repo, api = github.rest.repos, branch = 'main', path = 'updates.json';
  const {data:old} = await api.getContent({...repo,path,ref:branch});
  const previous = JSON.parse(Buffer.from(old.content,'base64').toString('utf8'))[0];
  if (!previous || !Number.isSafeInteger(previous.versionCode) || !Number.isSafeInteger(code))
    throw Error('Missing baseline or build number');
  if (previous.tag_name===tag && previous.assets[0].digest===asset.digest &&
      previous.assets[0].id===asset.id && previous.versionCode===code) {
    core.info('Public update feed already matches the verified file.');
    return;
  }
  if (code<=previous.versionCode) throw Error('The Android versionCode must increase for each new release.');
  const version = s => {
    const fields=s.replace(/^v/,'').split('.').map(Number);
    if (fields.length===2) fields.push(0);
    if (fields.length!==3 || !fields.every(Number.isSafeInteger)) throw Error('Invalid update version');
    return fields;
  };
  const now=version(tag), was=version(previous.tag_name);
  const i=now.findIndex((v,n)=>v!==was[n]);
  if (i<0 || now[i]<=was[i]) throw Error('The release version must increase.');
  const {id,name,browser_download_url,size,state,digest} = asset;
  const feed = [{tag_name:tag, versionCode:code, draft:false, published_at:new Date().toISOString(),
                 assets:[{id,name,browser_download_url,size,state,digest}]}];
  await api.createOrUpdateFileContents({...repo,branch,path,sha:old.sha,
    message:'Publish verified Android update '+tag,
    content:Buffer.from(JSON.stringify(feed,null,2)+'\n').toString('base64')});
  core.info('Updated public feed to '+tag);
}
module.exports = async function run(args) {
  const id = await verify({...args,onVerified:data=>refresh(args,data)});
  if (!id) return;
  const result=await prune({...args,expectedAssetId:id});
  if (result.status!=='ok') throw Error('Release changed. Stopping cleanup.');
  args.core.info('Deleted '+result.deleted.length+' older APK releases.');
};
module.exports.refresh=refresh;
