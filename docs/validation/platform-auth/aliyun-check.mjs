import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

// Replay the existing cloud credential/cancellation regression with the label
// already changed on main by cloud registration, without rewriting old evidence.
const source = await readFile(new URL('../aliyun-login/ui-check.mjs', import.meta.url), 'utf8')
const directory = await mkdtemp(join(tmpdir(), 'auth-cloud-ui-'))
try {
  const script = join(directory, 'check.mjs')
  await writeFile(script, source.replaceAll('已保存 · 待测试', '已绑定阿里云').replaceAll("name:'验证并保存',exact:true", "name:/验证并保存/"))
  await import(pathToFileURL(script))
} finally {
  await rm(directory, { recursive: true, force: true })
}
