import { Client } from 'pg'
import { decryptSensitiveDataStrict } from '../../src/lib/security.js'
import { hashAgentSecret, isValidAgentId, isValidAgentSecret, isAgentTimestampFresh, verifyAgentSignature,
  type AgentSigningPayload } from '../../src/lib/agent-auth.js'
import { readHostKernelInspection } from '../../src/lib/host-kernel-maintenance-plan.js'
import { closePrismaDatabase } from '../../src/db/prisma.js'

async function main() {
  const url = new URL(process.env.DATABASE_URL || '')
  if (url.hostname !== '127.0.0.1' || !['55453','55454'].includes(url.port) || !new RegExp('^/ip_roundtrip_[a-f0-9]{32}$').test(url.pathname))
    throw Error('RESTORED_AGENT_DATABASE_NOT_ISOLATED')
  let input = ''
  for await (const chunk of process.stdin) {
    input += chunk.toString()
    if (input.length > 65536) throw Error('RESTORED_AGENT_INPUT_LIMIT')
  }
  const requests = JSON.parse(input) as Array<{ agentId:string; hostId:number; branch:string; secretHash:string;
    signature:string; payload:AgentSigningPayload }>
  if (!Array.isArray(requests) || requests.length !== 2) throw Error('RESTORED_AGENT_FIXTURE_INVALID')
  const client = new Client({ connectionString:url.href })
  try {
    await client.connect()
    const rows = (await client.query('SELECT a.agent_id,a.host_id,a.version,a.secret_encrypted,a.secret_hash,h.security_hardening FROM host_agents a JOIN hosts h ON h.id=a.host_id WHERE a.agent_id=ANY($1::text[])', [requests.map(row=>row.agentId)])).rows
    if (rows.length !== requests.length) throw Error('RESTORED_AGENT_IDENTITY_MISSING')
    for (const request of requests) {
      const row = rows.find(row=>row.agent_id===request.agentId)
      if (!row || row.host_id!==request.hostId || !isValidAgentId(row.agent_id)) throw Error('RESTORED_AGENT_IDENTITY_CHANGED')
      if (row.version!==(request.branch==='3.25'?'v1.0.26':'v1.0.25')) throw Error('RESTORED_AGENT_VERSION_CHANGED')
      const plan = readHostKernelInspection(row.security_hardening.kernel.plan)
      if (plan.branch!==request.branch) throw Error('RESTORED_AGENT_BRANCH_CHANGED')
      const secret = decryptSensitiveDataStrict(row.secret_encrypted)
      if (!secret || !isValidAgentSecret(secret) || hashAgentSecret(secret)!==request.secretHash || row.secret_hash!==request.secretHash)
        throw Error('RESTORED_AGENT_SECRET_CHANGED')
      if (!isAgentTimestampFresh(request.payload.timestamp) || !verifyAgentSignature(secret,request.payload,request.signature))
        throw Error('RESTORED_ORIGINAL_AGENT_SIGNATURE_REJECTED')
      if (verifyAgentSignature(secret,{...request.payload,bodyHash:'0'.repeat(64)},request.signature) ||
        verifyAgentSignature(secret+'changed',request.payload,request.signature)) throw Error('RESTORED_AGENT_BAD_SIGNATURE_ACCEPTED')
    }
    console.log(JSON.stringify({ restoredAgentsVerified:rows.length, newProcess:true, readOnly:true }))
  } finally { await client.end(); await closePrismaDatabase() }
}
main().catch(error=>{
  console.error(JSON.stringify({code:error instanceof Error && /^RESTORED_[A-Z_]+$/.test(error.message)?error.message:'RESTORED_ALPINE_AGENT_CHECK_FAILED',type:error?.constructor?.name||'unknown'}))
  process.exitCode=1
})
