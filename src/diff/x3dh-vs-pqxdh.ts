export const TRANSCRIPT_DIFF = [
  { field: 'F for X25519', x3dh: '32 bytes', pqxdh: '32 bytes', changed: false },
  { field: 'DH outputs with DH4', x3dh: '128 bytes', pqxdh: '128 bytes', changed: false },
  { field: 'DH outputs without DH4', x3dh: '96 bytes', pqxdh: '96 bytes', changed: false },
  { field: 'SS', x3dh: 'absent', pqxdh: '32 bytes', changed: true },
  { field: 'KDF input with DH4', x3dh: '160 bytes', pqxdh: '192 bytes', changed: true },
  { field: 'KDF input without DH4', x3dh: '128 bytes', pqxdh: '160 bytes', changed: true },
  { field: 'Initial message', x3dh: 'no KEM CT', pqxdh: 'adds a 1,568-byte KEM ciphertext and a PQ prekey identifier. Total overhead depends on encoding', changed: true },
] as const