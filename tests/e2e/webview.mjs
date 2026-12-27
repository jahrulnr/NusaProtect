// Drives the app on Windows through the debugging port of its WebView2, with
// real key presses. Usage: node webview.mjs PORT COMMAND [ARGUMENT]
//   wait TEXT     until the heading is TEXT (60 seconds at most)
//   type TEXT     types into the field that has the focus
//   key NAME      presses a key: Enter, Tab or Space
//   shot FILE     saves a picture of the window
//   text          prints what the page says
import { writeFileSync } from "node:fs";

const [port, command, argument = ""] = process.argv.slice(2);
const deadline = Date.now() + 60_000;
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function page() {
  for (;;) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
      const found = list.find((target) => target.type === "page");
      if (found) return found.webSocketDebuggerUrl;
    } catch (error) {
      if (Date.now() > deadline) throw error;
    }
    if (Date.now() > deadline) throw new Error("The app has no page");
    await sleep(300);
  }
}

const socket = new WebSocket(await page());
await new Promise((resolve, reject) => {
  socket.onopen = resolve;
  socket.onerror = reject;
});
let last = 0;
const waiting = new Map();
socket.onmessage = ({ data }) => {
  const { id, result, error } = JSON.parse(data);
  waiting.get(id)?.(error ? Promise.reject(new Error(error.message)) : result);
};
const call = (method, params = {}) =>
  new Promise((resolve) => {
    waiting.set(++last, resolve);
    socket.send(JSON.stringify({ id: last, method, params }));
  });
const evaluate = async (expression) =>
  (await call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result.value;
const text = () => evaluate("document.body.innerText");

const KEYS = {
  Enter: { key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" },
  Tab: { key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 },
  Space: { key: " ", code: "Space", windowsVirtualKeyCode: 32, text: " " },
};

if (command === "wait") {
  while ((await evaluate("document.querySelector('h1')?.innerText")) !== argument) {
    if (Date.now() > deadline) {
      console.error(`Waited for "${argument}", but the app says:\n${await text()}`);
      process.exit(1);
    }
    await sleep(200);
  }
} else if (command === "type") {
  await call("Input.insertText", { text: argument });
} else if (command === "key") {
  await call("Input.dispatchKeyEvent", { type: "keyDown", ...KEYS[argument] });
  await call("Input.dispatchKeyEvent", { type: "keyUp", ...KEYS[argument] });
} else if (command === "shot") {
  await sleep(500);
  const { data } = await call("Page.captureScreenshot", { format: "png" });
  writeFileSync(argument, Buffer.from(data, "base64"));
} else if (command === "text") {
  console.log(await text());
} else {
  throw new Error(`Unknown command: ${command}`);
}
socket.close();
