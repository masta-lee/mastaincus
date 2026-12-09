import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { readFileSync } from 'node:fs'
import ts from 'typescript'
const require=createRequire(new URL('../../client/package.json',import.meta.url))
const {computed,ref}=require('vue'),sfc=require('vue/compiler-sfc')
const home=readFileSync(new URL('../../client/src/components/public/HomepageMapDemo.vue',import.meta.url),'utf8')
const atlas=readFileSync(new URL('../../client/src/components/public/HomeRegionAtlas.vue',import.meta.url),'utf8')
const homeSfc=sfc.parse(home),atlasSfc=sfc.parse(atlas)
assert.deepEqual(homeSfc.errors,[]);assert.deepEqual(atlasSfc.errors,[])
let controls=0
const check=(condition:unknown,message:string)=>{controls++;assert.ok(condition,message)}
const brand=home.match(/<RouterLink[^>]*class="brand"[\s\S]*?<\/RouterLink>/)?.[0]||''
check(brand.includes('class="brand-symbol"')&&brand.includes('width="28" height="18" rx="9"')&&brand.includes('stroke="currentColor"'),'compact outlined brand mark is local to the homepage lockup')
check(brand.includes('{{ brand.brandName }}')&&brand.includes(':aria-label="brand.brandName"'),'wordmark stays bound to actual configured brand text')
check(!brand.includes('brand.brandSubtitle')&&!brand.includes('<small>'),'homepage wordmark has no secondary subtitle')
check(!brand.includes('OCI')&&home.includes('brand.brandSubtitle'),'no hardcoded site identity; footer subtitle remains unchanged')
check(home.includes('font-size: 22px;')&&home.includes('.brand strong {\n    font-size: 18px;'),'compact desktop and narrow-screen wordmark sizes are explicit')
check(home.includes('api.packages.getPublicCatalog()')&&home.includes('presentation="minimal"'),'original real catalog and minimal home presentation remain')
check(atlas.includes(':class="{ \'is-focused\': !globalOverview }"')&&atlas.includes('.globe-atmosphere.is-focused { opacity: 0; }'),'only decorative atmosphere visibility follows overview state')
check(atlas.includes('transition: opacity 280ms ease;'),'atmosphere fades without changing geometry')
check(atlas.includes('MobileRegionGlobe v-if="globeTrial"')&&atlas.includes("route.query.mobile !== 'map'"),'mobile globe and explicit flat-map fallback remain')
check(atlas.includes("light ? '/maps/home-world-light.svg' : '/maps/home-world.svg'")&&atlas.includes('viewBox="0 0 1440 500"'),'original map assets and coordinates stay unchanged')
check(atlas.includes('atlasRegionPurchaseTarget(selected)')&&atlas.includes('selected.stock > 0 && !loading && !failed'),'original inventory/purchase gate stays unchanged')
check(home.includes('prefers-reduced-motion:reduce')&&atlas.includes('prefers-reduced-motion'),'reduced-motion behavior remains available')
for(const [filename,descriptor] of [['HomepageMapDemo.vue',homeSfc.descriptor],['HomeRegionAtlas.vue',atlasSfc.descriptor]] as const){
  assert.deepEqual(sfc.compileTemplate({source:descriptor.template.content,filename,id:'homepage-two-points',compilerOptions:{expressionPlugins:['typescript']}}).errors,[])
  for(const style of descriptor.styles)assert.deepEqual(sfc.compileStyle({source:style.content,id:'data-v-homepage-two-points',scoped:true}).errors,[])
  controls++
}
const file=ts.createSourceFile('atlas.ts',atlasSfc.descriptor.scriptSetup.content,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS)
let initializer:ts.Expression|undefined
function visit(node:ts.Node){if(ts.isVariableDeclaration(node)&&ts.isIdentifier(node.name)&&node.name.text==='globalOverview')initializer=node.initializer;ts.forEachChild(node,visit)}
visit(file);assert.ok(initializer)
const continent=ref('all'),activeRegionSlug=ref(''),zoom=ref(1)
const overview=new Function('computed','continent','activeRegionSlug','zoom','return '+initializer!.getText(file))(computed,continent,activeRegionSlug,zoom)
for(const [region,scale,active,expected] of [
 ['all',1,'',true],['all',1.05,'',true],['all',1.051,'',false],['all',2,'',false],['europe',1,'',false],
 ['north-america',1.6,'',false],['south-america',2,'',false],['asia-pacific',1,'',false],['middle-east-africa',1,'',false],
 ['all',1,'selected-region',false],['all',1,'',true]
] as const){continent.value=region;zoom.value=scale;activeRegionSlug.value=active;controls++;assert.equal(overview.value,expected,`${region}/${scale}/${active}`)}
console.log(`PASS ${controls} homepage lockup/atmosphere controls: configured one-line brand, original map/globe/purchase behavior, responsive templates/styles, overview-only fade and return; no server or production used`)
