import assert from 'node:assert/strict'
import { checkPublishedAgentRelease as check } from './check-agent-release-state.mjs'
const commit = 'a'.repeat(40), version = 'v1.0.5', ref = 'refs/tags/agent-v1.0.5'
const assets = ['incudal-agent-x86_64-v1.0.5', 'incudal-agent-aarch64-v1.0.5', 'LICENSE'].map((name, i) => ({ name, size: i + 1, digest: 'sha256:' + String(i).repeat(64) }))
const release = { tag_name: 'agent-v1.0.5', draft: false, prerelease: false, assets }
const valid = { release, refs: { [ref]: commit }, version, commit, assets }
assert.equal(check({ ...valid, release: null, refs: {} }), false)
assert.equal(check(valid), true)
assert.equal(check({ ...valid, refs: { [ref]: 'b'.repeat(40), [`${ref}^{}`]: commit } }), true)
assert.equal(check({ ...valid, commit: 'b'.repeat(40), identicalPublishedSource: commit }), true,
  'verified identical build inputs and asset digests may reuse the immutable published source after a panel-only commit')
assert.throws(() => check({ ...valid, commit: 'b'.repeat(40), identicalPublishedSource: 'c'.repeat(40) }))
for (const change of [
  { release: null }, { refs: {} }, { refs: { [ref]: 'b'.repeat(40) } },
  { release: { ...release, draft: true } }, { release: { ...release, prerelease: true } },
  { release: { ...release, assets: assets.slice(1) } },
  { release: { ...release, assets: [...assets, assets[0]] } },
  { release: { ...release, assets: assets.map((a, i) => i ? a : { ...a, digest: null }) } },
  { release: { ...release, assets: assets.map((a, i) => i ? a : { ...a, size: 99 }) } },
]) assert.throws(() => check({ ...valid, ...change }))
// The new distribution adds independent helpers. Building a candidate at the
// old VERSION must not mutate the original already published v1.0.17 assets.
const legacyVersion = 'v1.0.17', legacyRef = 'refs/tags/agent-v1.0.17'
const legacyAssets = ['incudal-agent-x86_64-v1.0.17', 'incudal-agent-aarch64-v1.0.17', 'LICENSE', 'publisher-manifest.json']
  .map((name, index) => ({ name, size: index + 1, digest: 'sha256:' + String(index).repeat(64) }))
const companionAssets = [...legacyAssets,
  ...['x86_64', 'aarch64'].map((arch, index) => ({ name: `incudal-agent-upgrade-supervisor-${arch}-${legacyVersion}`, size: index + 20, digest: 'sha256:' + 'f'.repeat(64) }))]
const legacyRelease = { tag_name: 'agent-v1.0.17', draft: false, prerelease: false, assets: legacyAssets }
const legacy = { release: legacyRelease, refs: { [legacyRef]: commit }, version: legacyVersion, commit, assets: legacyAssets }
assert.equal(check(legacy), true, 'the complete original immutable release remains valid on its original distribution contract')
assert.throws(() => check({ ...legacy, assets: companionAssets }), 'new helper assets must not be appended to or overwrite an existing v17 release')
assert.throws(() => check({ ...legacy, commit: 'b'.repeat(40), assets: companionAssets, identicalPublishedSource: commit }))
assert.throws(() => check({ ...legacy, assets: companionAssets, release: { ...legacyRelease, assets: companionAssets.slice(0, -1) } }))
const nextVersion = 'v1.0.18', nextRef = 'refs/tags/agent-v1.0.18'
const nextAssets = companionAssets.map(asset => ({ ...asset, name: asset.name.replaceAll(legacyVersion, nextVersion) }))
assert.equal(check({ release: null, refs: {}, version: nextVersion, commit, assets: nextAssets }), false)
assert.equal(check({ release: { ...legacyRelease, tag_name: 'agent-v1.0.18', assets: nextAssets }, refs: { [nextRef]: commit }, version: nextVersion, commit, assets: nextAssets }), true)
console.log('PASS Agent first publication, immutable source/assets, annotated tags, complete companions and refusal to change original v1.0.17 releases')
