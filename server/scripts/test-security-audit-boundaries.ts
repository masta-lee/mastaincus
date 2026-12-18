import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { csvEscape } from '../src/lib/csv-cell.js'
import { normalizeExternalHttpUrl } from '../src/lib/external-http-url.js'
import { normalizeExternalHttpUrl as clientLink } from '../../client/src/utils/external-http-url.js'
import { inspectTicketImage, MAX_TICKET_IMAGE_SIZE, MAX_TICKET_IMAGES_TOTAL_SIZE } from '../src/lib/ticket-image-limits.js'
import { reserveTicketImageProxy } from '../src/lib/request-budget.js'

for (const encode of [normalizeExternalHttpUrl, clientLink]) {
  for (const value of ['javascript:alert(1)','java\tscript:alert(1)','data:text/html,alert(1)','vbscript:msgbox(1)','file:///tmp/link','//example.com','https://user:pass@example.com','https://example.com/\u0000',null,{}]) assert.equal(encode(value),null)
  assert.equal(encode(' https://t.me/incudal_com '),'https://t.me/incudal_com')
  assert.equal(encode('http://example.com/help'),'http://example.com/help')
  assert.equal(encode(''),null)
}
for (const value of ['=1+1','+SUM(1,2)','-1+2','@SUM(1,2)','\t=1+1','\r=1+1','\n=1+1',' \t=1+1','\ufeff=1+1','\u0000=1+1']) {
  const encoded = csvEscape(value)
  assert.ok(encoded.startsWith("'") || encoded.startsWith('"\''), 'formula text must start with a literal quote after CSV parsing: '+JSON.stringify(value))
}
for (const value of [-12.34,'-12.34',0,'0.00','12.34','1e-3']) assert.equal(csvEscape(value),String(value))
assert.equal(csvEscape('a,b'),'"a,b"');assert.equal(csvEscape('a"b'),'"a""b"');assert.equal(csvEscape('line1\nline2'),'"line1\nline2"')
assert.equal(csvEscape(new Date('2026-12-18T00:00:00Z')),'2026-12-18T00:00:00.000Z')
assert.equal(csvEscape(null),'')
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVQIHWP4z8DwHwAFgAI/ScLbtAAAAABJRU5ErkJggg==','base64')
assert.deepEqual(inspectTicketImage(png,'image/png'),{width:1,height:1})
const gif=Buffer.from('R0lGODlhAQABAIABAP///wAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==','base64')
assert.deepEqual(inspectTicketImage(gif,'image/gif'),{width:1,height:1})
const webp=readFileSync(new URL('../../client/public/incudal_logo.webp',import.meta.url))
assert.ok(inspectTicketImage(webp,'image/webp').width>0)
assert.throws(()=>inspectTicketImage(Buffer.from('<html><script>alert(1)</script></html>'),'image/png'),/Image content/)
assert.throws(()=>inspectTicketImage(png,'image/jpeg'),/Image content/)
const huge = Buffer.from(png);huge.writeUInt32BE(8193,16)
assert.throws(()=>inspectTicketImage(huge,'image/png'),/Image dimensions/)
assert.equal(MAX_TICKET_IMAGE_SIZE,2*1024*1024);assert.equal(MAX_TICKET_IMAGES_TOTAL_SIZE,12*1024*1024)
const releases = Array.from({length:6},()=>reserveTicketImageProxy(100))
assert.ok(releases.every(Boolean));assert.equal(reserveTicketImageProxy(100),null)
const other = [reserveTicketImageProxy(200),reserveTicketImageProxy(201)]
assert.ok(other.every(Boolean));assert.equal(reserveTicketImageProxy(202),null)
for(const release of [...releases,...other]) { release!();release!() }
const available = reserveTicketImageProxy(100);assert.ok(available);available()
for (const path of ['../src/routes/logs.ts','../src/routes/admin-billing.ts']) assert.ok(readFileSync(new URL(path,import.meta.url),'utf8').includes("import { csvEscape } from '../lib/csv-cell.js'"))
console.log('Security audit boundary checks passed: safe links, literal CSV formulas with numeric amounts, actual image signature/dimensions and proxy reservations')
