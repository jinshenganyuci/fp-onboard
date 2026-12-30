// Minimal SOCKS5 CONNECT server with username/password auth, for local tests.
const net = require("node:net");

async function startTestSocks5Server({
  username = "proxyuser",
  password = "proxypass",
  port = 0,
} = {}) {
  const sockets = new Set();
  const stats = { connections: 0, authSuccess: 0, targets: [] };

  const server = net.createServer((client) => {
    sockets.add(client);
    client.once("close", () => sockets.delete(client));
    client.on("error", () => {});
    stats.connections += 1;

    let buffer = Buffer.alloc(0);
    let state = "greeting";
    let upstream = null;

    const sendReply = (code) => {
      client.write(Buffer.from([0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
    };

    const processBuffer = () => {
      while (true) {
        if (state === "greeting") {
          if (buffer.length < 2) return;
          const methodCount = buffer[1];
          if (buffer.length < 2 + methodCount) return;
          const methods = buffer.subarray(2, 2 + methodCount);
          buffer = buffer.subarray(2 + methodCount);
          if (!methods.includes(0x02)) {
            client.end(Buffer.from([0x05, 0xff]));
            return;
          }
          client.write(Buffer.from([0x05, 0x02]));
          state = "auth";
          continue;
        }
        if (state === "auth") {
          if (buffer.length < 2) return;
          const usernameLength = buffer[1];
          if (buffer.length < 2 + usernameLength + 1) return;
          const suppliedUser = buffer.subarray(2, 2 + usernameLength).toString("utf8");
          const passwordLength = buffer[2 + usernameLength];
          if (buffer.length < 2 + usernameLength + 1 + passwordLength) return;
          const suppliedPass = buffer
            .subarray(3 + usernameLength, 3 + usernameLength + passwordLength)
            .toString("utf8");
          buffer = buffer.subarray(3 + usernameLength + passwordLength);
          if (suppliedUser === username && suppliedPass === password) {
            stats.authSuccess += 1;
            client.write(Buffer.from([0x01, 0x00]));
            state = "request";
            continue;
          }
          client.end(Buffer.from([0x01, 0x01]));
          return;
        }
        if (state === "request") {
          if (buffer.length < 5) return;
          if (buffer[0] !== 0x05 || buffer[1] !== 0x01) {
            sendReply(0x07);
            client.end();
            return;
          }
          const atyp = buffer[3];
          let host = "";
          let cursor = 4;
          if (atyp === 0x01) {
            if (buffer.length < cursor + 4 + 2) return;
            host = [...buffer.subarray(cursor, cursor + 4)].join(".");
            cursor += 4;
          } else if (atyp === 0x03) {
            if (buffer.length < cursor + 1) return;
            const hostLength = buffer[cursor];
            cursor += 1;
            if (buffer.length < cursor + hostLength + 2) return;
            host = buffer.subarray(cursor, cursor + hostLength).toString("utf8");
            cursor += hostLength;
          } else {
            sendReply(0x08);
            client.end();
            return;
          }
          const port = buffer.readUInt16BE(cursor);
          cursor += 2;
          const leftover = buffer.subarray(cursor);
          buffer = Buffer.alloc(0);
          state = "connecting";
          stats.targets.push(`${host}:${port}`);
          upstream = net.connect(port, host, () => {
            sendReply(0x00);
            if (leftover.length) upstream.write(leftover);
            upstream.pipe(client);
            client.pipe(upstream);
          });
          sockets.add(upstream);
          upstream.once("close", () => sockets.delete(upstream));
          upstream.on("error", () => {
            try {
              sendReply(0x05);
            } catch {}
            client.destroy();
          });
          return;
        }
        return;
      }
    };

    client.on("data", (chunk) => {
      if (state === "tunnel") return;
      buffer = Buffer.concat([buffer, chunk]);
      processBuffer();
    });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  const address = server.address();
  return {
    port: address.port,
    stats,
    async close() {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

module.exports = { startTestSocks5Server };

if (require.main === module) {
  startTestSocks5Server({
    port: Number(process.env.TEST_SOCKS_PORT || 11082),
    username: process.env.TEST_SOCKS_USER || "proxyuser",
    password: process.env.TEST_SOCKS_PASS || "proxypass",
  }).then((server) => {
    console.log(`test socks5 on socks5://${process.env.TEST_SOCKS_USER || "proxyuser"}:${process.env.TEST_SOCKS_PASS || "proxypass"}@127.0.0.1:${server.port}`);
  });
}
