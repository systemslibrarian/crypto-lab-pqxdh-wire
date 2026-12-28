import { hkdfSync } from 'node:crypto'
import AxeBuilder from '@axe-core/playwright'

import { expect, test, type Page } from '@playwright/test'

async function completeHandshake(page: Page): Promise<void> {
  for (const expected of ['BUNDLE PUBLISHED', 'ALICE COMPLETE', 'MESSAGE SENT', 'BOB COMPLETE', 'MATCH']) {
    await page.locator('#step-button').click()
    await expect(page.locator('#protocol-status')).toContainText(expected)
  }
}

function fromHex(value: string): Buffer {
  return Buffer.from(value.trim(), 'hex')
}

test.beforeEach(async ({ page }) => {
  await page.goto('./')
})

test('recomputes the displayed SK independently from displayed KDF inputs', async ({ page }) => {
  await completeHandshake(page)
  const ids = ['value-f', 'value-dh1', 'value-dh2', 'value-dh3', 'value-dh4', 'value-ss']
  const fields = await Promise.all(ids.map((id) => page.locator(`[data-test="${id}"]`).textContent()))
  const inputKeyMaterial = Buffer.concat(fields.map((value) => fromHex(value ?? '')))
  const expected = Buffer.from(
    hkdfSync(
      'sha512',
      inputKeyMaterial,
      Buffer.alloc(64),
      Buffer.from('PQXDH_CURVE25519_SHA-512_ML-KEM-1024'),
      32,
    ),
  ).toString('hex')

  await expect(page.locator('[data-test="value-sk"]')).toHaveText(expected)
  await expect(page.locator('[data-test="alice-sk"]')).toHaveText(expected)
  await expect(page.locator('[data-test="bob-sk"]')).toHaveText(expected)
})

test('labels each X25519 transcript branch and separates local AD from the message fields', async ({ page }) => {
  await completeHandshake(page)
  await expect(page.locator('#bundle-title')).toContainText('supplied signing key')
  await expect(page.locator('#bundle-title')).toContainText('authenticated channel')
  await expect(page.locator('#message-panel dt')).toContainText(['Locally reconstructed AD'])
  await expect(page.locator('[data-claim="wire-ad-bytes"]')).toHaveAttribute('data-value', '1632')
  await expect(page.locator('#comparison-panel')).toContainText('keeps those values for inspection until Reset')

  await page.getByText('Open the transcript diff', { exact: true }).click()
  const withDh4 = page.getByRole('row').filter({ hasText: 'KDF input with DH4' })
  await expect(withDh4.getByRole('cell')).toHaveText(['160 bytes', '192 bytes'])
  const withoutDh4 = page.getByRole('row').filter({ hasText: 'KDF input without DH4' })
  await expect(withoutDh4.getByRole('cell')).toHaveText(['128 bytes', '160 bytes'])
  await page.getByText('Implementation profile and deviations', { exact: true }).click()
  await expect(page.getByText(/Its application component/)).toContainText('at least 8')
  const { violations } = await new AxeBuilder({ page })
    .include('#message-panel')
    .include('#comparison-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'])
    .analyze()
  expect(violations).toEqual([])
})

test('names each real rejection cause', async ({ page }) => {
  await page.locator('#bad-signature-button').click()
  await expect(page.locator('#bad-signature-output')).toContainText('Signed ML-KEM prekey signature verification failed')

  await page.locator('#tamper-button').click()
  await expect(page.locator('#tamper-output')).toContainText('Initial AEAD authentication failed')
})

test('derives no adversary SK until both modeled assumptions are granted', async ({ page }) => {
  await completeHandshake(page)
  const honestKey = await page.locator('[data-test="alice-sk"]').textContent()

  await page.locator('#quantum-toggle').check()
  await expect(page.locator('#recompute-panel')).toContainText('SS = UNKNOWN · SK = NOT DERIVED')
  await expect(page.locator('[data-test="adversary-sk"]')).toHaveCount(0)

  await page.locator('#lattice-toggle').check()
  await expect(page.locator('[data-test="adversary-sk"]')).toHaveText(honestKey ?? '')
})

test('shows last-resort reuse without claiming that reuse alone reveals SK', async ({ page }) => {
  await page.locator('#reuse-toggle').check()
  const output = page.locator('#reuse-output')
  await expect(output).toContainText('SAME PQ KEY ID')
  await expect(output).toContainText('Reuse does not reveal either SK by itself')
  await page.locator('#reuse-toggle').uncheck()
  // Hold the finished second encryption so an unchecked option is tested against a real late result.
  await page.evaluate(() => {
    let calls = 0
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle)
    crypto.subtle.encrypt = async (...args) => {
      const bytes = await encrypt(...args)
      if (++calls === 2) {
        await new Promise<void>((resolve) => {
          window.addEventListener('release-sample', () => resolve(), { once: true })
          document.body.dataset.sample = 'waiting'
        })
      }
      return bytes
    }
  })
  await page.locator('#reuse-toggle').check()
  await expect(page.locator('body')).toHaveAttribute('data-sample', 'waiting')
  await page.locator('#reuse-toggle').uncheck()
  await page.evaluate(async () => {
    window.dispatchEvent(new Event('release-sample'))
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()))
  })
  await expect(output).toHaveText('One-time PQ prekeys are available')
})

test('retires a completed handshake on reset and preserves it for a no-op check', async ({ page }) => {
  await completeHandshake(page)
  const honestKey = await page.locator('[data-test="alice-sk"]').textContent()
  await page.locator('#quantum-toggle').check()
  await page.locator('#quantum-toggle').check()
  await expect(page.locator('#comparison-panel')).toBeVisible()
  await expect(page.locator('[data-test="alice-sk"]')).toHaveText(honestKey ?? '')

  await page.locator('#reset-button').click()
  await expect(page.locator('#comparison-panel')).toBeHidden()
  await expect(page.locator('#bundle-panel')).toBeHidden()
  await expect(page.locator('#protocol-status')).toContainText('READY')
  await expect(page.locator('[data-test="alice-sk"]')).toHaveText('not available')
  await expect(page.locator('[data-test="bob-sk"]')).toHaveText('not available')
  await expect(page.locator('body')).not.toContainText(honestKey ?? '')
  for (const id of [
    'value-dh1',
    'value-dh2',
    'value-dh3',
    'value-dh4',
    'value-ss',
    'value-sk',
  ]) {
    await expect(page.locator(`[data-test="${id}"]`)).not.toHaveAttribute('title')
  }
})

test('keeps hidden states genuinely hidden', async ({ page }) => {
  await expect(page.locator('#bundle-panel')).toHaveAttribute('hidden', '')
  await expect(page.locator('#message-panel')).toHaveAttribute('hidden', '')
  await expect(page.locator('#comparison-panel')).toHaveAttribute('hidden', '')
  await expect(page.locator('#bundle-panel')).toBeHidden()

  const skipLink = page.locator('.skip-link')
  await expect(skipLink).toHaveAttribute('href', '#app')
  await skipLink.focus()
  await page.keyboard.press('Enter')
  await expect(page.locator('#app')).toBeFocused()
})

test('reaches the authenticated impersonation negative-claim fixture', async ({ page }) => {
  await page.locator('#impersonate-button').click()
  await expect(page.locator('#impersonate-output')).toContainText('PQ-CONFIDENTIAL — AND IMPERSONATED')
  await expect(page.getByText("Its prekey signature is classical", { exact: false })).toBeVisible()

  // §4.1d assertion 2: every check the page performs in this state must report
  // success on screen, read off the rendered verdicts rather than a flag.
  const checks = page.locator('[data-test="impersonate-checks"]')
  const rendered = (await checks.textContent()) ?? ''
  const verdicts = rendered.split(' · ').map((entry) => entry.trim()).filter(Boolean)
  expect(verdicts).toHaveLength(4)
  expect(verdicts.every((entry) => entry.endsWith(': PASS'))).toBe(true)
  await expect(checks).not.toContainText('FAIL')
  await expect(checks).toContainText("signer is Bob's identity key: PASS")
  await expect(checks).toContainText("Alice's initial AES-GCM message opened: PASS")
})

test('reaches both reduced-ratchet negative-claim outcomes', async ({ page }) => {
  await completeHandshake(page)
  await page.locator('#ratchet-button').click()
  await expect(page.locator('#ratchet-output')).toContainText('HEALED')
  await expect(page.locator('#ratchet-output')).not.toContainText('STILL READ')
  await expect(page.locator('#ratchet-output')).not.toContainText('DID NOT HEAL')

  // The HEALED verdict is evidence only if the chain it names actually moved:
  // four roots, all distinct, starting at the compromised session key.
  const compromised = (await page.locator('[data-test="alice-sk"]').textContent()) ?? ''
  const chain = ((await page.locator('[data-test="ratchet-roots"]').textContent()) ?? '')
    .replace('Root chain:', '')
    .split('→')
    .map((root) => root.trim())
  expect(chain).toHaveLength(4)
  expect(new Set(chain).size).toBe(4)
  expect(chain[0]).toBe(compromised.slice(0, 8))

  await page.locator('#quantum-toggle').check()
  await expect(page.locator('[data-test="ratchet-roots"]')).toHaveCount(0)
  await page.locator('#ratchet-button').click()
  await expect(page.locator('#ratchet-output')).toContainText('NO RECOVERY — OBSERVER STILL READS EACH ROOT')
  await expect(page.getByText('this is three DH-root updates', { exact: false })).toBeVisible()
})
