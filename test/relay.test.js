const assert = require("node:assert/strict");
const test = require("node:test");

const { buildSingBoxConfig, parseRelayUri, publicRelay } = require("../lib/relay");
const { parseProxyUrl } = require("../lib/proxy");

test("Parses AnyTLS URI with SNI, insecure and fragment name", () => {
  const relay = parseRelayUri(
    "anytls://secretpass123@198.51.100.10:8444/?sni=203.0.113.5&insecure=1#AnyTLS-Test",
  );
  assert.equal(relay.protocol, "anytls");
  assert.equal(relay.host, "198.51.100.10");
  assert.equal(relay.port, 8444);
  assert.equal(relay.name, "AnyTLS-Test");
  assert.deepEqual(relay.outbound, {
    type: "anytls",
    tag: "relay",
    server: "198.51.100.10",
    server_port: 8444,
    password: "secretpass123",
    tls: {
      enabled: true,
      server_name: "203.0.113.5",
      insecure: true,
    },
  });
  const pub = publicRelay(relay);
  assert.equal(pub.password, undefined);
  assert.equal(pub.name, "AnyTLS-Test");
});

test("Builds chained sing-box config with landing SOCKS5 detouring through AnyTLS relay", () => {
  const relay = parseRelayUri("anytls://pw@198.51.100.10:8444/?sni=example.com&insecure=1#Relay");
  const landing = parseProxyUrl("socks5://user1:pass1@203.0.113.20:50101");
  const cfg = buildSingBoxConfig({ listenPort: 19999, relay, landingProxy: landing });
  assert.equal(cfg.inbounds[0].type, "mixed");
  assert.equal(cfg.inbounds[0].listen_port, 19999);
  assert.equal(cfg.route.final, "landing");
  const landingOut = cfg.outbounds.find((o) => o.tag === "landing");
  assert.equal(landingOut.type, "socks");
  assert.equal(landingOut.detour, "relay");
  assert.equal(landingOut.server, "203.0.113.20");
  assert.equal(landingOut.server_port, 50101);
  assert.equal(landingOut.username, "user1");
  assert.equal(landingOut.password, "pass1");
  const relayOut = cfg.outbounds.find((o) => o.tag === "relay");
  assert.equal(relayOut.type, "anytls");
});

test("Parses VLESS Reality, Trojan, Shadowsocks and Hysteria2 URIs", () => {
  const vless = parseRelayUri(
    "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=reality&sni=www.apple.com&pbk=PUBKEY&sid=abcd&fp=chrome#Reality1",
  );
  assert.equal(vless.outbound.type, "vless");
  assert.equal(vless.outbound.tls.reality.public_key, "PUBKEY");

  const trojan = parseRelayUri("trojan://mypw@t.example.com:443?sni=t.example.com&allowInsecure=1#T1");
  assert.equal(trojan.outbound.type, "trojan");
  assert.equal(trojan.outbound.tls.insecure, true);

  const ssCred = Buffer.from("aes-256-gcm:sspass").toString("base64");
  const ss = parseRelayUri(`ss://${ssCred}@1.2.3.4:8388#SS1`);
  assert.equal(ss.outbound.type, "shadowsocks");
  assert.equal(ss.outbound.method, "aes-256-gcm");
  assert.equal(ss.outbound.password, "sspass");

  const hy2 = parseRelayUri("hy2://hy2pw@h.example.com:443?sni=h.example.com&insecure=1#HY2");
  assert.equal(hy2.outbound.type, "hysteria2");
  assert.equal(hy2.outbound.password, "hy2pw");
});
