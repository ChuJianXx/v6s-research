// In-memory transport only. No browser, OS HID access, or firmware writes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {HIDLink, defaults, dpiPacket, packet} from '../vendor/2.5/protocol.js';

class MemoryDevice extends EventTarget {
  constructor(reply) {
    super();
    this.vendorId = 0x395a;
    this.productId = 11;
    this.opened = false;
    this.sent = [];
    this.reply = reply;
  }
  async open() { this.opened = true; }
  async close() { this.opened = false; }
  async sendReport(reportId, payload) {
    const request = Uint8Array.of(reportId, ...payload);
    this.sent.push(request);
    const response = this.reply?.(request);
    if (!response) return;
    const event = Object.assign(new Event('inputreport'), {
      reportId: response[0],
      data: new DataView(response.buffer, response.byteOffset + 1, 63),
    });
    queueMicrotask(() => this.dispatchEvent(event));
  }
}

function response(request, status = 0) {
  const reply = packet(request[1]);
  reply[62] = status;
  reply[63] = reply.slice(0, 63).reduce((sum, value) => (sum + value) & 255, 0);
  return reply;
}

function dpi500() {
  const profile = defaults(5);
  profile.dpi[1] = 500;
  return dpiPacket(profile);
}

test('DPI settings promise remains pending when sending succeeds without an answer', async () => {
  const device = new MemoryDevice(() => null);
  const link = new HIDLink(undefined, undefined, 5);
  await link.open(device);
  try {
    let settled = false;
    const pending = link.send(dpi500(), 40);
    pending.then(() => { settled = true; }, () => { settled = true; });
    await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(device.sent.length, 1);
    assert.equal(settled, false);
    await assert.rejects(pending, {name: 'TimeoutError'});
  } finally { await link.close(); }
});

test('DPI settings require a matching successful device reply', async () => {
  const device = new MemoryDevice(request => response(request));
  const link = new HIDLink(undefined, undefined, 5);
  await link.open(device);
  try {
    const request = dpi500();
    const answer = await link.send(request, 80);
    assert.equal(answer[1], request[1]);
    assert.equal(answer[62], 0);
  } finally { await link.close(); }
});

test('DPI rejection status rejects the settings promise', async () => {
  const device = new MemoryDevice(request => response(request, 1));
  const link = new HIDLink(undefined, undefined, 5);
  await link.open(device);
  try { await assert.rejects(link.send(dpi500(), 80), /状态 1/); }
  finally { await link.close(); }
});

test('unrelated device replies cannot complete a DPI write', async () => {
  const device = new MemoryDevice(() => packet(12));
  const link = new HIDLink(undefined, undefined, 5);
  await link.open(device);
  try { await assert.rejects(link.send(dpi500(), 25), {name: 'TimeoutError'}); }
  finally { await link.close(); }
});

test('bad reply checksum cannot complete a DPI write', async () => {
  const device = new MemoryDevice(request => {
    const reply = response(request);
    reply[63] ^= 1;
    return reply;
  });
  const link = new HIDLink(undefined, undefined, 5);
  await link.open(device);
  try { await assert.rejects(link.send(dpi500(), 25), {name: 'TimeoutError'}); }
  finally { await link.close(); }
});
