// Local, single-user WebAuthn acceptance fixture for the ZeroVault Alpha extension.
// Use --es256 for ES256 software passkey acceptance; default is ML-DSA-65 (-49). All data is held in memory.
import assert from 'node:assert/strict'
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto'
import { createServer } from 'node:http'

const hash = data => createHash('sha256').update(data).digest()
const decode = data => Buffer.from(data, 'base64url')
const rp = 'localhost'
const algorithm = process.argv.includes('--es256') ? -7 : -49
const name = algorithm === -7 ? 'ES256' : 'ML-DSA-65'
let challenge, credential

function verified(publicBytes, auth, clientHash, signature) {
  const message = Buffer.concat([auth, clientHash])
  if (algorithm === -7) {
    assert.equal(publicBytes.length, 64)
    const key = createPublicKey({ format: 'jwk', key: {
      kty: 'EC', crv: 'P-256',
      x: publicBytes.subarray(0, 32).toString('base64url'),
      y: publicBytes.subarray(32).toString('base64url'),
    } })
    return verify('sha256', message, key, signature)
  }
  assert.equal(publicBytes.length, 1952)
  const spki = Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'), publicBytes])
  const key = createPublicKey({ format: 'der', type: 'spki', key: spki })
  return verify(null, message, key, signature)
}

function publicKeyBytes(cose) {
  if (algorithm === -7) {
    assert.equal(cose.length, 77)
    assert.equal(cose.subarray(0, 10).toString('hex'), 'a5010203262001215820')
    assert.equal(cose.subarray(42, 45).toString('hex'), '225820')
    return Buffer.concat([cose.subarray(10, 42), cose.subarray(45)])
  }
  assert.equal(cose.subarray(0, 10).toString('hex'), 'a30107033830205907a0')
  const publicBytes = cose.subarray(10)
  assert.equal(publicBytes.length, 1952)
  return publicBytes
}

if (process.argv[2] === '--verify') {
  const chunks = []
  for await (const chunk of process.stdin) chunks.push(chunk)
  const { pub, auth, challengeHash, signature } = JSON.parse(Buffer.concat(chunks).toString())
  assert(verified(decode(pub), decode(auth), decode(challengeHash), decode(signature)))
  process.exit(0)
}

const page = `<!doctype html><meta charset="utf-8"><title>ZeroVault ${name} 验收</title>
<h1>${name} 通行密钥验收</h1><p>启用 ZeroVault 凭据扩展，选择 mock 保险箱。</p>
<button id="create">注册（仅 ${algorithm}）</button> <button id="get">登录并验签</button><pre id="result"></pre>
<script>
const bytes = s => Uint8Array.fromBase64(s, {alphabet:'base64url'})
const b64 = b => new Uint8Array(b).toBase64({alphabet:'base64url', omitPadding:true})
async function run(kind) {
  const options = await (await fetch('/options/' + kind, {method:'POST'})).json()
  const common = {challenge:bytes(options.challenge), timeout:60000}
  const create = kind === 'create'
  const c = create ? await navigator.credentials.create({publicKey:{...common,
    rp:{name:'ZeroVault fixture', id:'localhost'}, user:{id:bytes(options.handle), name:'fixture', displayName:'Fixture'},
    authenticatorSelection:{residentKey:'required', userVerification:'required'}, pubKeyCredParams:[{type:'public-key',alg:${algorithm}}]}})
    : await navigator.credentials.get({publicKey:{...common, rpId:'localhost', userVerification:'required',
    allowCredentials:[{type:'public-key',id:bytes(options.id)}]}})
  const r = c.response
  const body = {id:c.id, client:b64(r.clientDataJSON), auth:b64(create ? r.getAuthenticatorData() : r.authenticatorData)}
  if (!create) body.signature = b64(r.signature)
  const response = await fetch('/finish/' + kind, {method:'POST', body:JSON.stringify(body)})
  if (!response.ok) throw Error(await response.text())
  return create ? '已保存 ${name} 公钥。' : '服务端 ${name} 验签通过。'
}
for (const b of document.querySelectorAll('button')) b.onclick = async () => {
  try { result.textContent = await run(b.id) } catch (e) { result.textContent = String(e) }
}
</script>`

const server = createServer(async (req, res) => {
  try {
    const host = rp + ':' + server.address().port
    assert.equal(req.headers.host, host)
    res.setHeader('Cache-Control', 'no-store')
    if (req.method === 'GET' && req.url === '/') {
      res.setHeader('Content-Type', 'text/html; charset=utf-8')
      return res.end(page)
    }
    assert.equal(req.method, 'POST')
    assert.equal(req.headers.origin, 'http://' + host)
    const [, action, kind] = /^\/(options|finish)\/(create|get)$/.exec(req.url)
    if (action === 'options') {
      if (kind === 'get') assert(credential, '请先注册')
      challenge = { kind, value: randomBytes(32).toString('base64url'), expires: Date.now() + 60000 }
      return res.end(JSON.stringify({ challenge: challenge.value, handle: 'AQ', id: credential?.id }))
    }
    let body = ''
    for await (const part of req) {
      body += part
      assert(body.length <= 32768)
    }
    const { id, auth, client, signature } = JSON.parse(body)
    const expected = challenge
    challenge = undefined
    assert(expected && expected.expires > Date.now() && expected.kind === kind)
    const json = JSON.parse(decode(client))
    assert.equal(json.origin, 'http://' + host)
    assert.equal(json.type, 'webauthn.' + kind)
    assert.equal(json.challenge, expected.value)
    const data = decode(auth)
    assert(data.subarray(0, 32).equals(hash(rp)))
    assert.equal(data[32] & 5, 5)
    assert.equal(data[32] & 0x18, 0x18, '软件通行密钥缺少必需的备份标志')
    if (kind === 'create') {
      assert(data[32] & 0x40)
      const end = 55 + data.readUInt16BE(53)
      assert(end > 55)
      assert.equal(data.subarray(55, end).toString('base64url'), id)
      credential = { id, pub: publicKeyBytes(data.subarray(end)) }
    } else {
      assert.equal(id, credential.id)
      assert(verified(credential.pub, data, hash(decode(client)), decode(signature)))
    }
    res.end('OK')
  } catch {
    res.writeHead(400).end('凭据或请求验证失败')
  }
})
server.listen(0, '127.0.0.1', () => console.log('打开 http://localhost:' + server.address().port))
