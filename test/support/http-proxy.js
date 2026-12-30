// Minimal authenticated HTTP CONNECT proxy used only for local manual testing.
const http = require("node:http");
const net = require("node:net");

const port = Number(process.env.TEST_PROXY_PORT || 11081);
const username = process.env.TEST_PROXY_USER || "proxyuser";
const password = process.env.TEST_PROXY_PASS || "proxypass";
const expectedAuth = `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;

const server = http.createServer((req, res) => {
  res.writeHead(405, { "Content-Type": "text/plain" });
  res.end("CONNECT only");
});

server.on("connect", (req, clientSocket, head) => {
  if (req.headers["proxy-authorization"] !== expectedAuth) {
    clientSocket.write(
      'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="test"\r\nConnection: close\r\n\r\n',
    );
    clientSocket.destroy();
    return;
  }
  const match = /^\[?([^\]]+)\]?:(\d+)$/.exec(req.url || "");
  if (!match) {
    clientSocket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    clientSocket.destroy();
    return;
  }
  const [, host, portText] = match;
  const upstream = net.connect(Number(portText), host, () => {
    clientSocket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (head && head.length) {
      upstream.write(head);
    }
    upstream.pipe(clientSocket);
    clientSocket.pipe(upstream);
  });
  upstream.on("error", () => clientSocket.destroy());
  clientSocket.on("error", () => upstream.destroy());
});

server.listen(port, "127.0.0.1", () => {
  console.log(`test proxy on http://${username}:${password}@127.0.0.1:${port}`);
});
