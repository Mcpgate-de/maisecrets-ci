// The unmutated suite registers every test. A replay worker replaces the selection
// while one mutation is active and restores this file before taking the next one.
import { test } from 'claude-code/testing'

const selection: string[] | null = null

export function testFor(file: string): typeof test {
  if (selection === null) return test
  const selected = new Set(selection)
  if (!selection.some(id => id.startsWith(`${file}::`))) {
    // Claude rejects a test file that loads without registering any tests.
    test('replay: no owning tests in this file', () => {})
  }
  return (name, body) => {
    if (selected.has(`${file}::${name}`)) test(name, body)
  }
}
