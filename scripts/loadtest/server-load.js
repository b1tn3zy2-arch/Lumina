// Lumina Server — k6 load test
// Usage: k6 run scripts/loadtest/server-load.js
//
// Scenarios:
//   - Ramp up to 100 concurrent users over 2 min
//   - Steady at 100 for 5 min
//   - Spike to 500 for 2 min
//   - Ramp down

import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
  stages: [
    { duration: '2m', target: 100 },
    { duration: '5m', target: 100 },
    { duration: '2m', target: 500 },
    { duration: '5m', target: 500 },
    { duration: '2m', target: 0 },
  ],
  thresholds: {
    http_req_duration: ['p(95)<200', 'p(99)<500'],
    http_req_failed: ['rate<0.01'],
  },
};

const BASE_URL = __ENV.BASE_URL || 'https://staging-api.lumina.io';

function randomBytes(n) {
  const arr = new Uint8Array(n);
  crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
}

export default function () {
  // Health check
  const health = http.get(`${BASE_URL}/healthz`);
  check(health, { 'health status 200': (r) => r.status === 200 });
  sleep(1);

  // Registration
  const username = `load_${Date.now()}_${__VU}`;
  const pubKey = randomBytes(32);
  const seedHash = randomBytes(32);

  const regPayload = JSON.stringify({
    username,
    public_key_ed25519: [...Uint8Array.from(atob(pubKey.slice(0, 32)), c => c.charCodeAt(0))],
    seed_phrase_hash: [...Uint8Array.from(atob(seedHash.slice(0, 32)), c => c.charCodeAt(0))],
    device_name: 'loadtest',
    device_platform: 'web',
  });

  const reg = http.post(`${BASE_URL}/api/v1/auth/register`, regPayload, {
    headers: { 'Content-Type': 'application/json' },
  });
  check(reg, { 'register status 200': (r) => r.status === 200 });

  sleep(2);
}
