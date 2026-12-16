// Exercise the real page's form behavior, including hidden secrets and failed saves.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

function configRows(group) {
  return group.children.flatMap(child => child.className === "config-row" ? [child] : configRows(child));
}
function configCategories(group) {
  return group.children.flatMap(child => child.className === "config-subgroup" ? [child] : child.className === "config-family" ? configCategories(child) : []);
}
function configRow(group, key) {
  return configRows(group).find(row => row.children[1]?.children.some(child => child.name === key));
}

async function page() {
  const elements = new Map();
  const allElements = [];
  function element() {
    const item = {
      children: [],
      style: {},
      dataset: {},
      disabled: false,
      setCustomValidity(message) {
        this.validationMessage = message;
      },
      focus() {
        this.focused = true;
      },
      listeners: {},
      value: "",
      classList: { toggle() {} },
      append(...children) {
        this.children.push(...children);
      },
      insertBefore(child, reference) {
        const index = this.children.indexOf(reference);
        this.children.splice(index < 0 ? this.children.length : index, 0, child);
      },
      replaceChildren() {
        this.children = [];
      },
      setAttribute(key, value) {
        this[key] = value;
      },
      dispatchEvent(event) {
        this.listeners[event.type]?.(event);
        return !event.defaultPrevented;
      },
      addEventListener(name, fn) {
        const previous = this.listeners[name];
        this.listeners[name] = previous ? (...args) => { previous(...args); return fn(...args); } : fn;
      },
      reportValidity() {
        this.reported = true;
        return !this.validationMessage;
      },
    };
    allElements.push(item);
    return item;
  }
  const context = vm.createContext({
    document: {
      createElement: element,
      createElementNS: element,
      getElementById(id) {
        if (!elements.has(id)) elements.set(id, element());
        return elements.get(id);
      },
      querySelectorAll: (selector) => selector === "*" ? allElements : [],
      documentElement: { lang: "zh-CN" },
    },
    window: { addEventListener() {} },
    URL,
    Event,
    AbortController,
    setTimeout,
    clearTimeout,
    fetch: async () => ({ ok: true, json: async () => ({ authenticated: false }) }),
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../web/admin/i18n.js"), "utf8"), context);
  vm.runInContext(fs.readFileSync(path.join(__dirname, "../web/admin/app.js"), "utf8"), context);
  vm.runInContext('function plannerControl(id) { return document.querySelectorAll("*").filter(el => el.id === id).at(-1); }', context);
  // The submit button exists in the real static document before any submit event.
  vm.runInContext('$("vpn-managed-file-save")', context);
  await new Promise(setImmediate);
  context.fields = [
    {
      key: "password",
      value: "__SGATE_KEEP_EXISTING_PASSWORD__",
      secret: true,
      group: "代理与通道",
      description: "密码",
    },
    {
      key: "target",
      value: "127.0.0.1:9001",
      secret: false,
      group: "代理与通道",
      description: "<script>bad()</script>",
    },
    {
      key: "admin_enabled",
      value: "true",
      secret: false,
      group: "Web 管理",
      description: "启用管理",
    },
  ];
  vm.runInContext('renderConfigFields(fields, {cli_overrides: ["target"]})', context);
  return { context, elements };
}

test("form groups rows, masks secrets and submits only explicitly changed values", async () => {
  const { context, elements } = await page();
  assert.equal(elements.get("config-fields").children.length, 2);
  assert.equal(vm.runInContext("configInputs[0].input.type", context), "password");
  assert.equal(vm.runInContext("configInputs[0].input.value", context), "");
  assert.equal(vm.runInContext("JSON.stringify(configEdits())", context), "{}");
  vm.runInContext(
    'configInputs[1].input.value = "new#address"; configInputs[1].input.listeners.input()',
    context,
  );
  assert.deepEqual(JSON.parse(vm.runInContext("JSON.stringify(configEdits())", context)), {
    target: "new#address",
  });
  vm.runInContext("configInputs[0].input.listeners.input()", context);
  assert.equal(
    JSON.parse(vm.runInContext("JSON.stringify(configEdits())", context)).password,
    undefined,
  );
  const row = elements.get("config-fields").children[0].children[2];
  assert.equal(row.children[0].children[1].textContent, "服务端默认转发的后端 TCP 地址，格式为主机:端口。");
  assert.equal(row.children[0].children[2].textContent, "命令行优先");
});

test("configuration sections retain independent collapse state for each role", async () => {
  const { context, elements } = await page();
  vm.runInContext('renderConfigFields(fields, {}, "client")', context);
  let groups = elements.get("config-fields").children;
  assert.equal(groups[0].className, "config-group");
  assert.equal(groups[0].children[0].textContent, "代理映射");
  assert.ok(groups.every(group => group.open === false));
  groups[0].open = true;
  groups[0].listeners.toggle();
  assert.equal(groups[1].open, false);
  vm.runInContext('renderConfigFields(fields, {}, "client")', context);
  groups = elements.get("config-fields").children;
  assert.equal(groups[0].open, true);
  assert.equal(groups[1].open, false);
  vm.runInContext('renderConfigFields(fields, {}, "server")', context);
  assert.ok(elements.get("config-fields").children.every(group => group.open === false));
  vm.runInContext('renderConfigFields(fields, {}, "client")', context);
  assert.equal(elements.get("config-fields").children[0].open, true);
});

test("invalid fields reveal their collapsed section before validation feedback", async () => {
  const { context, elements } = await page();
  const group = elements.get("config-fields").children[0];
  group.open = false;
  context.collapsedGroup = group;
  vm.runInContext('configInputs[1].input.closest = () => collapsedGroup; configInputs[1].rule = {required:true}; configInputs[1].input.value = ""; configInputs[1].dirty = true; validateConfigForm()', context);
  assert.equal(group.open, true);
  assert.equal(vm.runInContext('configInputs[1].input.focused', context), true);
});

test("failed save retains edits and restores controls without exposing raw content", async () => {
  const { context, elements } = await page();
  let payload;
  context.api = async (_, options) => {
    payload = JSON.parse(options.body);
    throw new Error("配置已被其他操作修改");
  };
  vm.runInContext(
    'revision="r1"; configInputs[1].input.value="new"; configInputs[1].input.listeners.input()',
    context,
  );
  await vm.runInContext("saveConfig(true)", context);
  assert.deepEqual(payload, { fields: { target: "new" }, revision: "r1", apply: true });
  assert.equal(elements.get("notice").textContent, "配置已被其他操作修改");
  assert.equal(elements.get("reload-config").disabled, false);
  assert.equal(vm.runInContext("configInputs[1].input.disabled", context), false);
  assert.equal(vm.runInContext("configInputs[1].input.value", context), "new");
});

test("single-row save keeps other edits and advances the revision for the next save", async () => {
  const { context, elements } = await page();
  const requests = [];
  let finish;
  context.api = async (_, options) => {
    requests.push(JSON.parse(options.body));
    return new Promise((resolve) => {
      finish = resolve;
    });
  };
  vm.runInContext(
    'revision="r1"; configInputs[0].input.value="new-secret"; configInputs[0].input.listeners.input(); configInputs[1].input.value="127.0.0.1:9002"; configInputs[1].input.listeners.input()',
    context,
  );
  const saving = vm.runInContext("saveConfigField(configInputs[1])", context);
  await vm.runInContext("saveConfigField(configInputs[0]); saveConfig(true)", context);
  assert.equal(requests.length, 1, "overlapping mutations must be blocked");
  assert.equal(vm.runInContext("configInputs[0].saveButton.disabled", context), true);
  finish({ revision: "r2" });
  await saving;
  assert.deepEqual(requests[0], {
    fields: { target: "127.0.0.1:9002" },
    revision: "r1",
    apply: false,
  });
  assert.equal(vm.runInContext("revision", context), "r2");
  assert.equal(vm.runInContext("configInputs[1].dirty", context), false);
  assert.equal(vm.runInContext("configInputs[0].input.value", context), "new-secret");
  assert.equal(vm.runInContext("configInputs[0].dirty", context), true);
  assert.match(elements.get("pending-label").textContent, /有未保存修改/);
  const second = vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.equal(requests[1].revision, "r2");
  finish({ revision: "r3" });
  await second;
  assert.equal(vm.runInContext("configInputs[0].input.value", context), "");
  assert.equal(vm.runInContext("configInputs[0].dirty", context), false);
  assert.equal(vm.runInContext("configInputs[0].saveButton.disabled", context), true);
});

test("failed single-row save preserves its draft and revision for retry", async () => {
  const { context, elements } = await page();
  context.api = async () => {
    throw new Error("配置校验失败");
  };
  vm.runInContext(
    'revision="r1"; configInputs[1].input.value="bad"; configInputs[1].input.listeners.input()',
    context,
  );
  await vm.runInContext("saveConfigField(configInputs[1])", context);
  assert.equal(vm.runInContext("revision", context), "r1");
  assert.equal(vm.runInContext("configInputs[1].input.value", context), "bad");
  assert.equal(vm.runInContext("configInputs[1].dirty", context), true);
  assert.equal(vm.runInContext("configInputs[1].saveButton.title", context), "保存此项");
  assert.equal(vm.runInContext("configInputs[1].saveButton.disabled", context), false);
  assert.equal(elements.get("notice").textContent, "配置校验失败");
});

test("save icons start disabled, enable on edits and disable again on revert", async () => {
  const { context } = await page();
  assert.equal(
    vm.runInContext("configInputs.every(entry => entry.saveButton.disabled)", context),
    true,
  );
  assert.match(vm.runInContext("configInputs[1].saveButton.innerHTML", context), /<svg /);
  vm.runInContext(
    'configInputs[1].input.value="changed"; configInputs[1].input.listeners.input()',
    context,
  );
  assert.equal(vm.runInContext("configInputs[1].saveButton.disabled", context), false);
  vm.runInContext(
    "configInputs[1].input.value=configInputs[1].original; configInputs[1].input.listeners.input()",
    context,
  );
  assert.equal(vm.runInContext("configInputs[1].saveButton.disabled", context), true);
  vm.runInContext(
    'configInputs[0].input.value="new-password"; configInputs[0].input.listeners.input()',
    context,
  );
  assert.equal(vm.runInContext("configInputs[0].saveButton.disabled", context), false);
  vm.runInContext(
    'configInputs[0].input.value=""; configInputs[0].input.listeners.input(); setConfigBusy(true); setConfigBusy(false)',
    context,
  );
  assert.equal(vm.runInContext("configInputs[0].saveButton.disabled", context), true);
});

test("logout waits for server cleanup, prevents duplicate clicks and removes local drafts", async () => {
  const { context, elements } = await page();
  let finish;
  let calls = 0;
  context.api = async (route) => {
    assert.equal(route, "logout");
    calls++;
    return new Promise((resolve) => {
      finish = resolve;
    });
  };
  vm.runInContext(
    'state={authenticated:true,csrf:"secret-csrf"}; epoch=10; configInputs[0].input.value="draft-password"',
    context,
  );
  const pending = vm.runInContext("logoutAdmin()", context);
  await vm.runInContext("logoutAdmin()", context);
  assert.equal(calls, 1);
  assert.equal(elements.get("logout").disabled, true);
  assert.equal(vm.runInContext("state.authenticated", context), true);
  finish({ ok: true });
  await pending;
  assert.equal(vm.runInContext("state.authenticated", context), false);
  assert.equal(vm.runInContext("state.csrf", context), undefined);
  assert.equal(vm.runInContext("epoch", context), 11);
  assert.equal(vm.runInContext("configInputs.length", context), 0);
  assert.equal(elements.get("config-fields").children.length, 0);
  assert.equal(elements.get("dashboard").hidden, true);
  assert.equal(elements.get("auth").hidden, false);
  assert.match(elements.get("auth-help").textContent, /会话已清理/);
});

test("logout failure keeps authentication and drafts available for retry", async () => {
  const { context, elements } = await page();
  context.api = async () => {
    throw new Error("退出登录失败");
  };
  vm.runInContext('state={authenticated:true}; configInputs[0].input.value="draft"', context);
  await vm.runInContext("logoutAdmin()", context);
  assert.equal(vm.runInContext("state.authenticated", context), true);
  assert.equal(vm.runInContext("configInputs[0].input.value", context), "draft");
  assert.equal(elements.get("logout").disabled, false);
  assert.equal(elements.get("notice").textContent, "退出登录失败");
});

test("a delayed configuration response cannot refill the page after logout", async () => {
  const { context, elements } = await page();
  let finish;
  context.api = async (route) =>
    route === "config"
      ? new Promise((resolve) => {
          finish = resolve;
        })
      : { ok: true };
  vm.runInContext("state={authenticated:true}", context);
  const pending = vm.runInContext("loadConfig()", context);
  await vm.runInContext("logoutAdmin()", context);
  finish({ fields: context.fields, revision: "old" });
  await pending;
  assert.equal(elements.get("config-fields").children.length, 0);
  assert.equal(vm.runInContext("revision", context), "");
});

test("proxy mappings render as pairs, submit structured data, and preserve other drafts", async () => {
  const { context, elements } = await page();
  context.fields.push({
    key: "proxies",
    kind: "proxies",
    group: "代理与通道",
    mappings: [
      { listen: "127.0.0.1:9001", server: "ws://localhost:8081/tunnel", addr: "localhost:8080" },
    ],
  });
  vm.runInContext('renderConfigFields(fields, {}); revision="r1"', context);
  assert.equal(vm.runInContext("configInputs[3].rows.length", context), 1);
  assert.equal(vm.runInContext("configInputs[3].saveButton.disabled", context), true);
  vm.runInContext(
    'configInputs[1].input.value="other-draft"; configInputs[1].input.listeners.input(); configInputs[3].rows[0].addr.value="localhost:8088"; configInputs[3].rows[0].addr.listeners.input()',
    context,
  );
  let payload;
  context.api = async (_, options) => {
    payload = JSON.parse(options.body);
    return { revision: "r2" };
  };
  await vm.runInContext("saveConfigField(configInputs[3])", context);
  assert.deepEqual(payload, {
    fields: {},
    proxies: [
      { listen: "127.0.0.1:9001", server: "ws://localhost:8081/tunnel", addr: "localhost:8088" },
    ],
    revision: "r1",
    apply: false,
  });
  assert.equal(vm.runInContext("configInputs[1].input.value", context), "other-draft");
  assert.equal(vm.runInContext("configInputs[3].saveButton.disabled", context), true);
  const editor = elements.get("config-fields").children[0].children.at(-1);
  const add = editor.children.at(-1);
  add.listeners.click();
  assert.equal(vm.runInContext("configInputs[3].rows.length", context), 2);
  const second = editor.children[2].children[1];
  second.children.find((child) => child.className === "proxy-actions").children.at(-1).listeners.click();
  assert.equal(vm.runInContext("configInputs[3].rows.length", context), 1);
  assert.equal(vm.runInContext("configInputs[3].dirty", context), false);
});

test("failed proxy save keeps mapping draft, revision and editable controls", async () => {
  const { context } = await page();
  context.fields.push({
    key: "proxies",
    kind: "proxies",
    group: "代理与通道",
    mappings: [{ listen: "127.0.0.1:9001", server: "ws://localhost/tunnel" }],
  });
  vm.runInContext(
    'renderConfigFields(fields, {}); revision="r1"; configInputs[3].rows[0].listen.value="bad"; configInputs[3].rows[0].listen.listeners.input()',
    context,
  );
  context.api = async () => {
    throw new Error("端口无效");
  };
  await vm.runInContext("saveConfigField(configInputs[3])", context);
  assert.equal(vm.runInContext("revision", context), "r1");
  assert.equal(vm.runInContext("configInputs[3].dirty", context), true);
  assert.equal(vm.runInContext("configInputs[3].rows[0].listen.disabled", context), false);
  assert.equal(vm.runInContext("configInputs[3].rows[0].listen.value", context), "bad");
});

test("client configurations without proxies get an empty structured editor first", async () => {
  const { context } = await page();
  vm.runInContext('renderConfigFields(fields, {cli_overrides:["proxies"]}, "client")', context);
  assert.equal(vm.runInContext("configInputs[0].kind", context), "proxies");
  assert.equal(vm.runInContext("configInputs[0].rows.length", context), 0);
  assert.equal(vm.runInContext("configInputs[0].saveButton.disabled", context), true);
  assert.equal(vm.runInContext("JSON.stringify(configEdits())", context), "{}");
});

test("mapping add/delete/clear saves preserve password and ordinary drafts across consecutive commits", async () => {
  const { context } = await page();
  context.fields.push({
    key: "proxies",
    kind: "proxies",
    group: "代理与通道",
    mappings: [{ listen: "127.0.0.1:9001", server: "ws://localhost/tunnel", addr: "backend:80" }],
  });
  vm.runInContext(
    'renderConfigFields(fields, {}, "client"); revision="r1"; configInputs.find(e=>e.key==="password").input.value="unsaved-password"; configInputs.find(e=>e.key==="password").input.listeners.input(); configInputs.find(e=>e.key==="target").input.value="other-draft"; configInputs.find(e=>e.key==="target").input.listeners.input()',
    context,
  );
  const requests = [];
  let complete;
  context.api = async (_, options) => {
    requests.push(JSON.parse(options.body));
    return new Promise((resolve) => {
      complete = resolve;
    });
  };
  vm.runInContext(
    'configInputs[0].controls[0].listeners.click(); configInputs[0].rows[1].listen.value="127.0.0.1:9002"; configInputs[0].rows[1].server.value="wss://localhost/tunnel"; configInputs[0].rows[1].server.listeners.input()',
    context,
  );
  let pending = vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.equal(vm.runInContext("configInputs[0].controls.every(c=>c.disabled)", context), true);
  await vm.runInContext("saveConfigField(configInputs[0]); saveConfig(true)", context);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].proxies.length, 2);
  assert.deepEqual(requests[0].fields, {});
  complete({ revision: "r2" });
  await pending;
  assert.equal(
    vm.runInContext('configInputs.find(e=>e.key==="password").input.value', context),
    "unsaved-password",
  );
  assert.equal(
    vm.runInContext('configInputs.find(e=>e.key==="target").input.value', context),
    "other-draft",
  );
  vm.runInContext(
    'configInputs[0].controls.find(c=>c.textContent==="删除").listeners.click()',
    context,
  );
  pending = vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.equal(requests[1].revision, "r2");
  assert.equal(requests[1].proxies.length, 1);
  complete({ revision: "r3" });
  await pending;
  vm.runInContext(
    'configInputs[0].controls.find(c=>c.textContent==="删除").listeners.click()',
    context,
  );
  pending = vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.deepEqual(requests[2], { fields: {}, proxies: [], revision: "r3", apply: false });
  complete({ revision: "r4" });
  await pending;
  assert.equal(vm.runInContext("configInputs[0].saveButton.disabled", context), true);
  assert.equal(vm.runInContext('configInputs.find(e=>e.key==="password").dirty', context), true);
  assert.equal(vm.runInContext('configInputs.find(e=>e.key==="target").dirty', context), true);
});

test("noise summary reports running values independently of edited file fields", async () => {
  const { context } = await page();
  assert.equal(vm.runInContext('noiseDescription({mode:"off"})', context), " · 本端白噪音：关闭");
  const random = vm.runInContext(
    'noiseDescription({mode:"random",interval_min:"1s",interval_max:"3s",min_bytes:1024,max_bytes:10485760})',
    context,
  );
  assert.match(random, /1s～3s/);
  assert.match(random, /10.0 MiB/);
  const scenarios = vm.runInContext(
    'noiseDescription({mode:"random",interval_min:"1s",interval_max:"3s",min_bytes:1024,max_bytes:4096,traffic:false,idle:true,empty:false,idle_after:"100ms"})',
    context,
  );
  assert.match(scenarios, /传输中 不发，空闲 发送，无连接 不发/);
  assert.match(scenarios, /空闲阈值 100ms/);
  assert.match(
    vm.runInContext(
      'noiseDescription({mode:"fixed",interval:"500ms",min_bytes:1024,max_bytes:10240})',
      context,
    ),
    /500ms/,
  );
});

test("typed fields show units and reject invalid values before saving without losing drafts", async () => {
  const { context, elements } = await page();
  context.fields = [
    {
      key: "noise-max-bytes",
      value: "10M",
      group: "代理与通道",
      validation: {
        type: "bytes",
        required: true,
        min: "0",
        max: "10485760",
        hint: "单位字节；支持 K/M，最多 10M",
      },
    },
    {
      key: "heartbeat",
      value: "20s",
      group: "代理与通道",
      validation: {
        type: "duration",
        required: true,
        min: "0",
        max: "9223372036854775807",
        hint: "单位 ms/s/m/h",
      },
    },
    {
      key: "password",
      value: "hidden",
      secret: true,
      group: "代理与通道",
      validation: { type: "password", max: "1024" },
    },
  ];
  vm.runInContext('renderConfigFields(fields, {}); revision="r1"', context);
  assert.match(
    elements.get("config-fields").children[0].children[1].children[0].children[1].textContent,
    /单位字节/,
  );
  let calls = 0;
  context.api = async () => {
    calls++;
    return { revision: "r2" };
  };
  for (const value of ["11M", "-1", "1.5M", "abc", ""]) {
    context.bad = value;
    vm.runInContext(
      "configInputs[0].input.value=bad; configInputs[0].input.listeners.input()",
      context,
    );
    await vm.runInContext("saveConfigField(configInputs[0])", context);
    assert.equal(calls, 0);
    assert.equal(vm.runInContext("revision", context), "r1");
    assert.equal(vm.runInContext("configInputs[0].input.value", context), value);
    assert.equal(vm.runInContext("configInputs[0].input.focused", context), true);
    assert.equal(vm.runInContext("configInputs[0].error.hidden", context), false);
  }
  vm.runInContext(
    'configInputs[1].input.value="2"; configInputs[1].input.listeners.input(); configInputs[2].input.value="draft-password"; configInputs[2].input.listeners.input(); configInputs[0].input.value="2M"; configInputs[0].input.listeners.input()',
    context,
  );
  await vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.equal(calls, 1, "another row's unsaved invalid draft blocked this valid single save");
  assert.equal(vm.runInContext("configInputs[2].input.value", context), "draft-password");
  await vm.runInContext("saveConfig(true)", context);
  assert.equal(calls, 1, "whole-form save sent an invalid duration");
  assert.match(elements.get("notice").textContent, /heartbeat/);
});

test("field formats cover units, overflow, endpoints, choices, framework values and password bytes", async () => {
  const { context } = await page();
  const cases = [
    ["heartbeat", "1h30m", { type: "duration", min: "0", max: "9223372036854775807" }, true],
    [
      "heartbeat",
      "9223372036854775808ns",
      { type: "duration", min: "0", max: "9223372036854775807" },
      false,
    ],
    ["heartbeat", "1", { type: "duration" }, false],
    ["buffer-bytes", "4M", { type: "integer" }, false],
    ["max-streams", "1.5", { type: "integer" }, false],
    [
      "admin_session_timeout",
      "500ms",
      { type: "duration", min: "1000000000", max: "31536000000000000" },
      false,
    ],
    ["master_wakeup", "-", { type: "seconds", min: "0", max: "2147483647" }, true],
    ["master_wakeup", "10s", { type: "seconds" }, false],
    ["listen", "[::1]:9081", { type: "listen" }, true],
    ["listen", ":0", { type: "listen" }, true],
    ["addr", "bad_host:9", { type: "address" }, false],
    ["target", "999.1.1.1:80", { type: "address" }, false],
    ["target", "localhost:65536", { type: "address" }, false],
    ["allowed-targets", "localhost:80,[::1]:443", { type: "addresses" }, true],
    ["server", "http://localhost/tunnel", { type: "url" }, false],
    ["server", "wss://user:pass@localhost/tunnel", { type: "url" }, false],
    ["server", "wss://localhost:65536/tunnel", { type: "url" }, false],
    ["master_service", "127.0.0.1|9001,127.0.0.1|9002", { type: "listeners" }, true],
    ["master_service", "127.0.0.1|9001,127.0.0.1|9001", { type: "listeners" }, false],
    ["send-addr", "maybe", { type: "boolean", choices: ["true", "false"] }, false],
    ["master_type", "udp", { type: "enum", choices: ["sock", "inet", "unix"] }, false],
    ["master_args", "-password a#b", { type: "text" }, false],
    ["path", "/tunnel?x=1", { type: "route" }, false],
    ["password", "密".repeat(342), { type: "password", max: "1024" }, false],
  ];
  for (const [key, value, rule, valid] of cases) {
    context.check = { key, value, rule };
    assert.equal(
      vm.runInContext('configValueError(check.key,check.value,check.rule)===""', context),
      valid,
      key + " " + value,
    );
  }
});

test("related rows must be saved together and invalid proxy drafts never reach the API", async () => {
  const { context, elements } = await page();
  context.fields = [
    ...["noise-interval", "noise-interval-min", "noise-interval-max"].map((key) => ({
      key,
      value: "0",
      group: "代理与通道",
      validation: { type: "duration", required: true, min: "0", max: "9223372036854775807" },
    })),
    {
      key: "proxies",
      kind: "proxies",
      group: "代理与通道",
      mappings: [
        { listen: "127.0.0.1:9001", server: "ws://localhost/tunnel" },
        { listen: "127.0.0.1:9002", server: "ws://localhost/tunnel" },
      ],
    },
  ];
  vm.runInContext('renderConfigFields(fields, {}); revision="r1"', context);
  let payload,
    calls = 0;
  context.api = async (_, options) => {
    calls++;
    payload = JSON.parse(options.body);
    return { revision: "r2" };
  };
  vm.runInContext(
    'configInputs[1].input.value="1s";configInputs[1].input.listeners.input();configInputs[2].input.value="3s";configInputs[2].input.listeners.input()',
    context,
  );
  await vm.runInContext("saveConfigField(configInputs[1])", context);
  assert.equal(calls, 0);
  assert.match(elements.get("notice").textContent, /整页保存/);
  context.loadConfig = async () => {};
  await vm.runInContext("saveConfig(false)", context);
  assert.equal(calls, 1);
  assert.deepEqual(payload.fields, { "noise-interval-min": "1s", "noise-interval-max": "3s" });
  vm.runInContext(
    'configInputs[3].rows[1].listen.value="127.0.0.1:9001";configInputs[3].rows[1].listen.listeners.input()',
    context,
  );
  await vm.runInContext("saveConfigField(configInputs[3])", context);
  assert.equal(calls, 1);
  assert.match(elements.get("notice").textContent, /重复/);
  assert.equal(vm.runInContext("configInputs[3].rows[1].listen.value", context), "127.0.0.1:9001");
});

test("master_args validates option names, units, booleans and compact mapping JSON", async () => {
  const { context } = await page();
  context.rule = {
    type: "arguments",
    options: {
      "noise-max-bytes": { type: "bytes", min: "0", max: "10485760" },
      heartbeat: { type: "duration", min: "0", max: "9223372036854775807" },
      "send-addr": { type: "boolean", choices: ["true", "false"] },
      proxies: { type: "proxies" },
    },
  };
  for (const [value, valid] of [
    ["-noise-max-bytes 10M -heartbeat 1s -send-addr=false", true],
    ["-noise-max-bytes 11M", false],
    ["-unknown-option value", false],
    ["-heartbeat 2", false],
    ["-send-addr false", false],
    ['-proxies [{"listen":"127.0.0.1:9001","server":"ws://localhost/tunnel"}]', true],
    ["-proxies '[]'", false],
    ["-noise-max-bytes", false],
  ]) {
    context.value = value;
    assert.equal(
      vm.runInContext('configValueError("master_args",value,rule)===""', context),
      valid,
      value,
    );
  }
});

test("relationship validation catches reconnect, sizes, heartbeat, TLS and shared storage", async () => {
  const { context } = await page();
  for (const [values, key] of [
    [{ "reconnect-min": "2s", "reconnect-max": "1s" }, "reconnect-min"],
    [{ "noise-min-bytes": "10M", "noise-max-bytes": "1K" }, "noise-min-bytes"],
    [{ heartbeat: "20s", "heartbeat-timeout": "15s" }, "heartbeat-timeout"],
    [{ "buffer-bytes": "1024" }, "buffer-bytes"],
    [{ "tls-cert": "cert.pem", "tls-key": "" }, "tls-cert"],
    [
      { admin_users_file: "same", admin_session_dir: "same", admin_setup_token_file: "token" },
      "admin_users_file",
    ],
    [{ path: "/admin/api" }, "path"],
  ]) {
    context.values = values;
    context.key = key;
    assert.equal(vm.runInContext("configRelationErrors(values).has(key)", context), true, key);
  }
  context.values = {
    server: "",
    proxies: [{ listen: "127.0.0.1:9001", server: "ws://localhost/tunnel" }],
  };
  assert.equal(vm.runInContext("configRelationErrors(values).size", context), 0);
});

test("management allows wildcard HTTP and selects HTTPS with a complete certificate pair", async () => {
  const { context } = await page();
  context.values = {
    listen: "0.0.0.0:8081",
    "tls-cert": "",
    "tls-key": "",
    admin_enabled: "true",
  };
  vm.runInContext('configRole = "server"', context);
  assert.equal(vm.runInContext("configRelationErrors(values).size", context), 0);
  context.values["tls-cert"] = "cert.pem";
  assert.equal(vm.runInContext('configRelationErrors(values).has("tls-key")', context), true);
  context.values = { admin_listen: "0.0.0.0:9081", admin_tls_cert: "", admin_tls_key: "" };
  vm.runInContext('configRole = "client"', context);
  assert.equal(vm.runInContext("configRelationErrors(values).size", context), 0);
  context.values.admin_tls_cert = "cert.pem";
  assert.equal(vm.runInContext('configRelationErrors(values).has("admin_tls_key")', context), true);
  context.values.admin_tls_key = "key.pem";
  assert.equal(vm.runInContext("configRelationErrors(values).size", context), 0);
});

test(
  "all deployed application fields pass the frontend rules emitted by Go",
  {
    skip: !process.env.SGATE_CONFIG_RULES_REPORT,
  },
  async () => {
    const reports = JSON.parse(fs.readFileSync(process.env.SGATE_CONFIG_RULES_REPORT, "utf8"));
    for (const report of reports) {
      const { context, elements } = await page();
      context.report = report;
      vm.runInContext("renderConfigFields(report.fields,{},report.role)", context);
      assert.equal(
        vm.runInContext("validateConfigForm()", context),
        true,
        report.name + ": " + elements.get("notice").textContent,
      );
      assert.equal(
        vm.runInContext(
          'configInputs.every(entry => entry.kind === "proxies" || !!entry.rule.hint)',
          context,
        ),
        true,
        report.name,
      );
    }
  },
);

test("explicit text metadata keeps notification addresses editable when their value is no", async () => {
  const { context } = await page();
  context.fields = ["master_notify_addr", "master_notify_recipients"].map((key) => ({
    key,
    value: "no",
    validation: { type: "text", hint: "通知地址，可关闭。" },
  }));
  vm.runInContext("renderConfigFields(fields,{})", context);
  assert.equal(
    vm.runInContext('configInputs.every(entry => entry.input.type === "text")', context),
    true,
  );
});

test("live badges and save feedback reflect actual runtime without discarding other drafts", async () => {
  const { context, elements } = await page();
  context.fields = [
    {
      key: "noise-max-bytes",
      value: "10K",
      validation: { type: "bytes", max: "10485760", live: true },
    },
    { key: "target", value: "localhost:80", validation: { type: "address" } },
  ];
  vm.runInContext('renderConfigFields(fields,{cli_overrides:["noise-max-bytes"]})', context);
  const group = elements.get("config-fields").children[0];
  assert.match(group.children[1].children[0].children.at(-1).textContent, /即时生效.*命令行已覆盖/);
  context.api = async () => ({
    revision: "r2",
    requires_restart: false,
    live_applied: ["noise-max-bytes"],
    runtime: { noise: { mode: "off" }, cli_overrides: ["noise-max-bytes"] },
  });
  vm.runInContext(
    'configInputs[0].input.value="1M";configInputs[0].input.listeners.input();configInputs[1].input.value="localhost:81";configInputs[1].input.listeners.input()',
    context,
  );
  await vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.match(elements.get("notice").textContent, /无需重启代理/);
  assert.match(elements.get("notice").textContent, /命令行覆盖项仍使用启动值/);
  assert.equal(vm.runInContext("configInputs[1].dirty", context), true);
  assert.equal(vm.runInContext("configInputs[1].input.value", context), "localhost:81");
  assert.match(elements.get("pending-label").textContent, /有未保存修改.*已生效/);
  assert.match(
    vm.runInContext(
      'configSaveMessage({live_applied:["noise-interval"],requires_restart:true})',
      context,
    ),
    /其他配置仍待应用/,
  );
});

test("traffic samples distinguish tiny business traffic from noise and handle reset or missing counters", async () => {
  const { context } = await page();
  context.lastSample = {
    time_ms: 1000,
    tx_bytes: 100,
    rx_bytes: 200,
    noise_tx_bytes: 10,
    noise_rx_bytes: 20,
    business_tx_bytes: 1,
    business_rx_bytes: 2,
  };
  context.nextSample = {
    time_ms: 2000,
    tx_bytes: 4194404,
    rx_bytes: 201,
    noise_tx_bytes: 1034,
    noise_rx_bytes: 20,
    business_tx_bytes: 5,
    business_rx_bytes: 6,
  };
  const rates = JSON.parse(
    vm.runInContext("JSON.stringify(trafficRates(nextSample,lastSample))", context),
  );
  assert.equal(rates.tx, 4194304);
  assert.equal(rates.noiseTX, 1024);
  assert.equal(rates.businessTX, 4);
  assert.equal(rates.noiseRX, 0);
  assert.equal(vm.runInContext("trafficRates(nextSample,null)", context), null);
  assert.equal(
    vm.runInContext("trafficRates({...nextSample,time_ms:1000},lastSample)", context),
    null,
  );
  assert.equal(
    vm.runInContext("trafficRates({...nextSample,tx_bytes:0},lastSample)", context),
    null,
  );
  assert.equal(
    vm.runInContext(
      "trafficRates({...nextSample,business_tx_bytes:undefined},lastSample).businessTX",
      context,
    ),
    null,
  );
  assert.match(
    vm.runInContext(
      "noiseObservationText(nextSample,trafficRates(nextSample,lastSample))",
      context,
    ),
    /4 B\/s/,
  );
  assert.match(
    vm.runInContext(
      "noiseActivityText({tunnels:1,traffic:1,idle:0,empty:0,permitted:0,suppressed_traffic:1})",
      context,
    ),
    /业务活跃暂停 1 条.*后台业务数据/,
  );
  assert.match(vm.runInContext("noiseActivityText({tunnels:0})", context), /没有在线隧道/);
  assert.match(vm.runInContext("noiseActivityText(null)", context), /当前运行程序未提供/);
});

test("noise and business charts use independent scales instead of the total traffic peak", async () => {
  const { context, elements } = await page();
  const labels = [],
    arcs = [];
  const drawing = {
    measureText(value) { return { width: value.length * 6 }; },
    scale() {},
    setLineDash() {},
    beginPath() {},
    moveTo() {},
    lineTo() {},
    stroke() {},
    closePath() {},
    fill() {},
    fillText(value) {
      labels.push(value);
    },
    arc(...value) {
      arcs.push(value);
    },
    createLinearGradient() {
      return { addColorStop() {} };
    },
  };
  context.document.getElementById("traffic-chart").clientWidth = 900;
  elements.get("traffic-chart").clientHeight = 250;
  elements.get("traffic-chart").getContext = () => drawing;
  context.chartPoints = [
    { time_ms: 59000, tx: 4194304, rx: 0, noiseTX: 1024, noiseRX: 0, businessTX: 4, businessRX: 0 },
    { time_ms: 60000, tx: 0, rx: 0, noiseTX: 1024, noiseRX: 0, businessTX: 4, businessRX: 0 },
  ];
  vm.runInContext("points=chartPoints;drawChart()", context);
  assert.match(labels[0], /MiB\/s/);
  elements.get("traffic-metric").value = "noise";
  labels.length = 0;
  arcs.length = 0;
  elements.get("traffic-metric").listeners.change();
  assert.match(labels[0], /KiB\/s/);
  assert.ok(arcs.at(-1)[1] < 100, "noise trace should be visibly above baseline");
  assert.equal(elements.get("traffic-chart-title").textContent, "白噪音负载带宽");
  elements.get("traffic-metric").value = "business";
  labels.length = 0;
  vm.runInContext("drawChart()", context);
  assert.match(labels[0], /B\/s/);
  assert.doesNotMatch(labels[0], /KiB|MiB/);
  vm.runInContext("points=[{time_ms:60000,tx:0,rx:0,businessTX:null,businessRX:null}]", context);
  arcs.length = 0;
  vm.runInContext("drawChart()", context);
  assert.equal(arcs.length, 0, "missing telemetry must not be drawn as measured zero");
});

test("hover selects only existing samples and keeps zero and missing values distinct", async () => {
  const { context } = await page();
  context.geometry = { left: 67, right: 657, top: 12, bottom: 240, width: 590, height: 228 };
  const index = (x, y, times) => {
    context.samples = times.map((time_ms) => ({ time_ms }));
    return vm.runInContext(`chartPointIndex({x:${x},y:${y}},geometry,samples)`, context);
  };
  const full = Array.from({ length: 61 }, (_, i) => i * 1000);
  assert.equal(index(67, 20, full), 0);
  assert.equal(index(657, 240, full), 60);
  assert.equal(index(647, 20, [59000, 60000]), 0);
  assert.equal(index(657, 20, [59000, 60000]), 1);
  assert.equal(index(67, 20, [59000, 60000]), -1, "unused left area has no samples");
  assert.equal(index(657, 20, [60000]), 0);
  assert.equal(index(657, 20, []), -1);
  assert.equal(index(658, 20, full), -1);
  assert.equal(index(67, 11, full), -1);
  // 不等间隔采样必须按时间命中，不能按数组下标等距拉伸。
  assert.equal(index(362, 20, [0, 1000, 30000, 60000]), 2);
  assert.equal(
    vm.runInContext("chartPointX({time_ms:30000},geometry,{start:0,end:60000})", context),
    362,
  );
  const ticks = [];
  context.tickDrawing = {
    beginPath() {},
    moveTo() {},
    lineTo() {},
    stroke() {},
    fillText(label, x) {
      ticks.push({ label, x });
    },
  };
  vm.runInContext("points=[{time_ms:60000}];drawChartTimeAxis(tickDrawing,geometry)", context);
  assert.equal(ticks.length, 13);
  assert.equal(ticks[0].x, 67);
  assert.equal(ticks.at(-1).x, 657);
  for (let i = 1; i < ticks.length; i++)
    assert.ok(Math.abs(ticks[i].x - ticks[i - 1].x - 590 / 12) < 1e-6);
  assert.equal(vm.runInContext("chartHoverRate(0)", context), "0 B/s");
  assert.equal(vm.runInContext("chartHoverRate(0.25)", context), "0.25 B/s");
  assert.equal(vm.runInContext("chartHoverRate(null)", context), "未提供");
  const sample = vm.runInContext(
    "trafficRates({time_ms:2000,tx_bytes:1,rx_bytes:1},{time_ms:1000,tx_bytes:0,rx_bytes:0})",
    context,
  );
  assert.equal(sample.time_ms, 2000);
});

test("hover tooltip follows selected metric, refresh and scaled pointer coordinates, then clears on leave", async () => {
  const { context, elements } = await page();
  const canvas = context.document.getElementById("traffic-chart");
  const arcs = [];
  const drawing = {
    measureText(value) { return { width: value.length * 6 }; },
    scale() {},
    setLineDash() {},
    beginPath() {},
    moveTo() {},
    lineTo() {},
    stroke() {},
    closePath() {},
    fill() {},
    fillText() {},
    arc(...v) {
      arcs.push(v);
    },
    createLinearGradient() {
      return { addColorStop() {} };
    },
  };
  canvas.clientWidth = 900;
  canvas.clientHeight = 250;
  canvas.getBoundingClientRect = () => ({ left: 100, top: 50, width: 1800, height: 500 });
  canvas.getContext = () => drawing;
  const tooltip = context.document.getElementById("traffic-tooltip");
  tooltip.style = {};
  tooltip.offsetWidth = 200;
  tooltip.offsetHeight = 100;
  context.chartPoints = [
    { time_ms: 1000, tx: 2048, rx: 0, noiseTX: 10, noiseRX: null, businessTX: 0.25, businessRX: 4 },
    { time_ms: 2000, tx: 4096, rx: 0, noiseTX: 20, noiseRX: null, businessTX: 0.5, businessRX: 8 },
  ];
  vm.runInContext("points=chartPoints;drawChart()", context);
  assert.equal(tooltip.hidden, true);
  canvas.listeners.pointermove({ clientX: 100 + 868 * 2, clientY: 50 + 150 * 2 });
  assert.equal(tooltip.hidden, false);
  assert.equal(elements.get("traffic-tooltip-tx").textContent, "4.00 KiB/s");
  assert.equal(elements.get("traffic-tooltip-rx").textContent, "0 B/s");
  assert.match(elements.get("traffic-tooltip-time").textContent, /采样时间/);
  assert.ok(parseFloat(tooltip.style.left) + tooltip.offsetWidth <= 900);
  assert.ok(parseFloat(tooltip.style.top) + tooltip.offsetHeight <= 250);
  elements.get("traffic-metric").value = "noise";
  elements.get("traffic-metric").listeners.change();
  assert.equal(elements.get("traffic-tooltip-tx").textContent, "20 B/s");
  assert.equal(elements.get("traffic-tooltip-rx").textContent, "未提供");
  elements.get("traffic-metric").value = "business";
  vm.runInContext("drawChart()", context);
  assert.equal(elements.get("traffic-tooltip-tx").textContent, "0.5 B/s");
  vm.runInContext("points[1]={...points[1],time_ms:3000,businessTX:0.75};drawChart()", context);
  assert.equal(elements.get("traffic-tooltip-tx").textContent, "0.75 B/s");
  canvas.listeners.pointerleave();
  assert.equal(tooltip.hidden, true);
  assert.equal(vm.runInContext("chartPointer", context), null);
  canvas.listeners.pointermove({ clientX: 100 + 20 * 2, clientY: 50 + 150 * 2 });
  assert.equal(tooltip.hidden, true, "axis labels and empty areas should not show values");
  canvas.listeners.pointermove({ clientX: 100 + 868 * 2, clientY: 50 + 150 * 2 });
  vm.runInContext("renderSignedOut()", context);
  assert.equal(tooltip.hidden, true);
  assert.equal(vm.runInContext("chartPointer", context), null);
});

test("offline business sessions explain zero noise and expose the last disconnect safely", async () => {
  const { context } = await page();
  context.activity = {
    tunnels: 0,
    offline: 1,
    offline_streams: 128,
    last_disconnect_ms: 60000,
    last_disconnect: "read: i/o timeout",
  };
  const text = vm.runInContext("noiseActivityText(activity)", context);
  assert.match(text, /离线保留 1 个会话、128 条业务连接/);
  assert.match(text, /等待客户端重连/);
  assert.match(text, /最近隧道断开.*i\/o timeout/);
});

test("receive backpressure is distinct from a disconnected tunnel", async () => {
  const { context } = await page();
  context.activity = {
    tunnels: 1,
    traffic: 0,
    idle: 1,
    empty: 0,
    permitted: 1,
    receive_buffer_bytes: 32768,
  };
  assert.match(
    vm.runInContext("noiseActivityText(activity)", context),
    /业务应用待接收 32.0 KiB.*仍可读取噪音和心跳/,
  );
});

test("language switches client and server forms without losing drafts, mappings or secrets", async () => {
  for (const role of ["client", "server"]) {
    const { context, elements } = await page();
    context.drawChart = () => {};
    context.role = role;
    vm.runInContext('renderConfigFields(fields, {cli_overrides: ["target"]}, role)', context);
    vm.runInContext(`
      const password = configInputs.find((entry) => entry.key === "password");
      password.input.value = "unsaved-private-password";
      password.input.listeners.input();
      const target = configInputs.find((entry) => entry.key === "target");
      target.input.value = "127.0.0.1:9012";
      target.input.listeners.input();
      const mapping = configInputs.find((entry) => entry.key === "proxies");
      if (mapping) {
        mapping.controls[0].listeners.click();
        mapping.rows[0].listen.value = "127.0.0.1:9013";
        mapping.rows[0].server.value = "ws://example.com/tunnel";
        mapping.rows[0].listen.listeners.input();
      }
    `, context);
    const before = vm.runInContext("JSON.stringify(configPayload(configEdits(), false))", context);
    let requests = 0;
    context.fetch = async () => { requests++; throw new Error("switch must not call API"); };
    for (const lang of ["en", "zh-CN", "en"]) {
      vm.runInContext(`sgateI18n.setLanguage(${JSON.stringify(lang)})`, context);
      assert.equal(context.document.documentElement.lang, lang);
      assert.equal(vm.runInContext("JSON.stringify(configPayload(configEdits(), false))", context), before);
      assert.equal(vm.runInContext('configInputs.find(e => e.key === "password").input.value', context), "unsaved-private-password");
      assert.equal(vm.runInContext('configInputs.find(e => e.key === "target").saveButton.disabled', context), false);
      assert.match(elements.get("pending-label").textContent, lang === "en" ? /Unsaved/ : /未保存/);
    }
    assert.equal(requests, 0);
    assert.equal(vm.runInContext('configInputs.find(e => e.key === "target").saveButton.title', context), "Save this setting");
    assert.equal(vm.runInContext('configInputs.find(e => e.key === "admin_enabled").input.children[0].textContent', context), "true (yes)");
  }
});

test("English validation, live state and chart labels preserve configuration values", async () => {
  const { context } = await page();
  context.drawChart = () => {};
  vm.runInContext('sgateI18n.setLanguage("en")', context);
  assert.equal(vm.runInContext('configValueError("heartbeat", "bad", {type:"duration"})', context), "Include a time unit, for example 500ms, 1s, 2m or 1h30m");
  assert.equal(vm.runInContext('chartMetric().title', context), "Live network bandwidth");
  assert.equal(vm.runInContext('t("单位必须填写：ns、us/µs、ms、s、m、h，可组合如 1m30s；0 的含义依参数而定。 0 使用默认 20s。")', context).includes("0 uses the default of 20s."), true);
  assert.match(vm.runInContext('configSaveMessage({applied: true})', context), /business proxy restarted/);
  assert.match(vm.runInContext('noiseActivityText({tunnels: 0})', context), /No online tunnel/);
  assert.equal(vm.runInContext('t("my-custom-description")', context), "my-custom-description");
});

test("switching after sign-in keeps account identity and localizes existing save feedback", async () => {
  const { context, elements } = await page();
  context.drawChart = () => {};
  context.loadConfig = async () => {};
  context.poll = () => {};
  context.api = async () => ({authenticated: true, role: "client", username: "管理员", expires: "2026-10-27T00:00:00Z", session_timeout_seconds: 3600});
  await vm.runInContext("refreshAuth()", context);
  vm.runInContext('notice(() => configSaveMessage({live_applied: ["heartbeat"]})); sgateI18n.setLanguage("en")', context);
  assert.equal(elements.get("user-label").textContent, "管理员");
  assert.equal(elements.get("session-user").textContent, "管理员");
  assert.match(elements.get("notice").textContent, /live settings updated/);
  vm.runInContext('sgateI18n.setLanguage("zh-CN")', context);
  assert.equal(elements.get("user-label").textContent, "管理员");
  assert.match(elements.get("notice").textContent, /在线参数已更新/);
});

test("mapping row save refreshes synchronized master_service while preserving unrelated drafts", async () => {
  const { context } = await page();
  context.fields = [
    {key: "proxies", kind: "proxies", mappings: [{listen: "127.0.0.1:9000", server: "ws://localhost/tunnel"}], group: "Proxy"},
    {key: "master_service", value: "127.0.0.1|9000", group: "Framework"},
    {key: "password", value: "", secret: true, group: "Proxy"},
  ];
  vm.runInContext('renderConfigFields(fields, {}, "client"); configInputs[0].controls[0].listeners.click(); configInputs[0].rows[1].listen.value="127.0.0.1:2022"; configInputs[0].rows[1].server.value="ws://localhost/tunnel"; configInputs[0].rows[1].listen.listeners.input(); configInputs[2].input.value="keep-private-draft"; configInputs[2].input.listeners.input()', context);
  context.api = async () => ({revision: "new", requires_restart: true, synced_fields: {master_service: "127.0.0.1|9000, 127.0.0.1|2022"}});
  await vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.equal(vm.runInContext("configInputs[1].input.value", context), "127.0.0.1|9000, 127.0.0.1|2022");
  assert.equal(vm.runInContext("configInputs[1].dirty", context), false);
  assert.equal(vm.runInContext("configInputs[2].input.value", context), "keep-private-draft");
  // A pending manual framework edit remains a draft against the new saved value.
  vm.runInContext('configInputs[1].input.value="127.0.0.1|9009"; configInputs[1].input.listeners.input(); configInputs[0].rows[0].addr.value="localhost:80"; configInputs[0].rows[0].addr.listeners.input()', context);
  await vm.runInContext("saveConfigField(configInputs[0])", context);
  assert.equal(vm.runInContext("configInputs[1].input.value", context), "127.0.0.1|9009");
  assert.equal(vm.runInContext("configInputs[1].original", context), "127.0.0.1|9000, 127.0.0.1|2022");
  assert.equal(vm.runInContext("configInputs[1].dirty", context), true);
});

test("mapping test uses only the row draft, debounces clicks, and does not save configuration", async () => {
  const { context } = await page();
  vm.runInContext('renderConfigFields([{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel",addr:"localhost:8088"}]}],{}); revision="unchanged"', context);
  let calls = 0, payload, finish;
  context.api = async (path, options) => {
    calls++;
    assert.equal(path, "proxy-test");
    payload = JSON.parse(options.body);
    return await new Promise((resolve) => { finish = resolve; });
  };
  const first = vm.runInContext("configInputs[0].rows[0].testButton.listeners.click()", context);
  assert.equal(vm.runInContext("configInputs[0].rows[0].testButton.disabled", context), true);
  await vm.runInContext("configInputs[0].rows[0].testButton.listeners.click()", context);
  assert.equal(calls, 1);
  assert.deepEqual(payload, {listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel",addr:"localhost:8088"});
  vm.runInContext("setConfigBusy(false)", context);
  assert.equal(vm.runInContext("configInputs[0].rows[0].testButton.disabled", context), true);
  finish({ok:true,stage:"backend",detail:"Tunnel authenticated; backend TCP reachable",elapsed_ms:12,test_id:"ab".repeat(32)});
  await first;
  assert.match(vm.runInContext("configInputs[0].rows[0].result.textContent", context), /连通成功.*12 ms.*测试编号：.*abab/);
  assert.equal(vm.runInContext("configInputs[0].testButton?.disabled", context), undefined);
  assert.equal(vm.runInContext("revision", context), "unchanged");
  assert.equal(vm.runInContext("JSON.stringify(configEdits())", context), "{}");
  context.drawChart = () => {};
  vm.runInContext('sgateI18n.setLanguage("en")', context);
  assert.match(vm.runInContext("configInputs[0].rows[0].result.textContent", context), /Connected.*Backend TCP.*Test ID:.*abab/);
});

test("mapping edits invalidate pending test results and invalid values never reach the API", async () => {
  const { context } = await page();
  vm.runInContext('renderConfigFields([{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel",addr:"localhost:8088"}]}],{})', context);
  let finish, calls = 0;
  context.api = async () => { calls++; return await new Promise((resolve) => { finish = resolve; }); };
  const pending = vm.runInContext("testProxyMapping(configInputs[0].rows[0])", context);
  vm.runInContext('configInputs[0].rows[0].addr.value="localhost:8089"; configInputs[0].rows[0].addr.listeners.input()', context);
  finish({ok:false,stage:"backend",detail:"backend TCP connection refused",elapsed_ms:1});
  await pending;
  assert.equal(vm.runInContext("configInputs[0].rows[0].result.hidden", context), true);
  assert.equal(vm.runInContext("configInputs[0].dirty", context), true);
  vm.runInContext('configInputs[0].rows[0].server.value="not-a-url"', context);
  await vm.runInContext("testProxyMapping(configInputs[0].rows[0])", context);
  assert.equal(calls, 1);
  assert.equal(vm.runInContext("configInputs[0].rows[0].result.hidden", context), false);
});

test("mapping test failures restore the button and preserve drafts", async () => {
  const { context } = await page();
  vm.runInContext('renderConfigFields([{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel"}]}],{})', context);
  context.api = async () => { throw new Error("network unavailable"); };
  await vm.runInContext("testProxyMapping(configInputs[0].rows[0])", context);
  assert.equal(vm.runInContext("configInputs[0].rows[0].testButton.disabled", context), false);
  assert.match(vm.runInContext("configInputs[0].rows[0].result.textContent", context), /network unavailable/);
  assert.equal(vm.runInContext("configInputs[0].rows[0].listen.value", context), "127.0.0.1:9001");
});

test("mapping results distinguish encrypted command failures and show the correlated test ID", async () => {
  const { context } = await page();
  vm.runInContext('renderConfigFields([{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel"}]}],{})', context);
  context.api = async () => ({ok:false,stage:"command",detail:"invalid connectivity test result command or test ID",elapsed_ms:3,test_id:"cd".repeat(32)});
  await vm.runInContext("testProxyMapping(configInputs[0].rows[0])", context);
  assert.match(vm.runInContext("configInputs[0].rows[0].result.textContent", context), /连通失败.*测试命令.*测试编号：.*cdcd/);
  assert.equal(vm.runInContext("configInputs[0].rows[0].testButton.disabled", context), false);
});

test("failed mapping tests display target and detailed error with safe text and bilingual labels", async () => {
  const { context } = await page();
  vm.runInContext('renderConfigFields([{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel"}]}],{})', context);
  context.api = async () => ({ok:false,stage:"backend",detail:"backend TCP connection refused",error:"dial tcp 127.0.0.1:8088: connect: connection refused <text>",target:"127.0.0.1:8088",elapsed_ms:2,test_id:"ab".repeat(32)});
  await vm.runInContext("testProxyMapping(configInputs[0].rows[0])", context);
  assert.match(vm.runInContext("configInputs[0].rows[0].result.textContent", context), /连通失败.*目标：127.0.0.1:8088.*错误：dial tcp.*connection refused <text>.*测试编号：/);
  context.drawChart = () => {};
  vm.runInContext('sgateI18n.setLanguage("en")', context);
  assert.match(vm.runInContext("configInputs[0].rows[0].result.textContent", context), /Connection failed.*Target: 127.0.0.1:8088.*Error: dial tcp.*Test ID:/);
});

test("managed mapping save automatically restarts and waits for the replacement without losing drafts", async () => {
  const { context, elements } = await page();
  context.fields.push({key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel"}]});
  vm.runInContext('renderConfigFields(fields,{}); revision="old"; configInputs[1].input.value="keep-draft";configInputs[1].input.listeners.input();configInputs[3].rows[0].listen.value="127.0.0.1:9002";configInputs[3].rows[0].listen.listeners.input()', context);
  const calls=[];
  context.renderRuntime=()=>{};
  context.waitForServiceRestart=async (pid,listeners)=>{assert.equal(pid,101);assert.deepEqual(listeners,["127.0.0.1:9002"]);return {revision:"new",runtime:{pid:102,running:true}}};
  context.api=async(route,options)=>{
    calls.push(route);
    if(route==="config")return {revision:"saved",requires_restart:true,service_restart_required:true,runtime:{pid:101,pending_listeners:["127.0.0.1:9002"]}};
    assert.equal(route,"restart-service");assert.equal(JSON.parse(options.body).expected_pid,101);return {restart_requested:true};
  };
  await vm.runInContext("saveConfigField(configInputs[3])",context);
  assert.deepEqual(calls,["config","restart-service"]);
  assert.equal(vm.runInContext("revision",context),"new");
  assert.equal(vm.runInContext("configInputs[1].input.value",context),"keep-draft");
  assert.match(elements.get("notice").textContent,/映射已生效/);
  assert.equal(vm.runInContext("serviceRestarting || configSaving",context),false);
});

test("failed automatic mapping restart never displays success", async () => {
 const {context,elements}=await page();
 context.api=async()=>{throw Object.assign(new Error("master_ctl unavailable"),{status:409})};
 await assert.rejects(vm.runInContext("restartSavedMappings({runtime:{pid:101}})",context),/master_ctl unavailable/);
 assert.doesNotMatch(elements.get("notice").textContent,/映射已生效/);
 assert.equal(vm.runInContext("serviceRestarting",context),false);
});

test("IP chart samples isolate peers, metrics and reset gaps without changing totals", async () => {
  const { context, elements } = await page();
  vm.runInContext(`
    const beforeIP = {time_ms:1000, by_ip:[{ip:"127.0.0.1",tx_bytes:10,rx_bytes:20,noise_tx_bytes:2,noise_rx_bytes:3,business_tx_bytes:5,business_rx_bytes:7}]};
    const afterIP = {time_ms:2000, by_ip:[{ip:"127.0.0.1",connections:2,tx_bytes:110,rx_bytes:220,noise_tx_bytes:12,noise_rx_bytes:23,business_tx_bytes:55,business_rx_bytes:77},{ip:"::1",connections:1,tx_bytes:30,rx_bytes:40}]};
    points=[{time_ms:2000,tx:999,rx:888,byIP:peerTrafficRates(afterIP,beforeIP)}];
    renderTrafficPeers(afterIP);
  `, context);
  const select = elements.get("traffic-ip");
  assert.equal(select.children.length, 3);
  select.value = "127.0.0.1";
  const filtered = JSON.parse(vm.runInContext("JSON.stringify(chartSamples()[0])", context));
  assert.equal(filtered.tx, 100);
  assert.equal(filtered.rx, 200);
  assert.equal(filtered.noiseTX, 10);
  assert.equal(filtered.businessRX, 70);
  vm.runInContext("renderTrafficScope(afterIP)", context);
  assert.match(elements.get("traffic-ip-summary").textContent, /127\.0\.0\.1.*2 个连接/);
  select.value = "::1";
  assert.equal(vm.runInContext("chartSamples()[0].tx", context), undefined);
  select.value = "";
  assert.equal(vm.runInContext("chartSamples()[0].tx", context), 999);
  assert.equal(vm.runInContext("peerTrafficRates({...afterIP,by_ip:[{ip:'127.0.0.1',tx_bytes:0,rx_bytes:0}]},beforeIP)['127.0.0.1']", context), null);
  select.value = "127.0.0.1";
  vm.runInContext("renderTrafficPeers({by_ip:[]})", context);
  assert.equal(select.value, "127.0.0.1");
  assert.match(select.children.at(-1).textContent, /已离线/);
});

test("tunnel usernames validate UTF-8 length and whitespace in both languages", async () => {
  const { context, elements } = await page();
  elements.get("traffic-chart").clientWidth = 0;
  for (const lang of ["zh-CN", "en"]) {
    vm.runInContext(`sgateI18n.setLanguage(${JSON.stringify(lang)})`, context);
    assert.equal(vm.runInContext('configValueError("username", "客户A", {type:"username"}, {})', context), "");
    assert.equal(vm.runInContext('configValueError("username", "", {type:"username"}, {})', context), "");
    assert.notEqual(vm.runInContext('configValueError("username", "two names", {type:"username"}, {})', context), "");
    assert.notEqual(vm.runInContext('configValueError("username", "界".repeat(43), {type:"username"}, {})', context), "");
  }
});

test("tunnel account rows hide existing passwords and retain other drafts across live saves", async () => {
  const { context, elements } = await page();
  context.accountsView = {enabled:true,path:"/private/accounts.json",revision:"v1",accounts:[{username:"alice",disabled:false},{username:"bob",disabled:false}]};
  vm.runInContext('state={authenticated:true,role:"server"}; renderTunnelAccounts(accountsView)', context);
  assert.equal(vm.runInContext('tunnelAccountRows[0].password.value',context), "");
  assert.equal(vm.runInContext('tunnelAccountRows[0].saveButton.disabled',context), true);
  vm.runInContext('tunnelAccountRows[1].password.value="bob-unsaved-secret"; tunnelAccountRows[1].password.listeners.input()',context);
  let payload;
  context.api = async (path,options) => {
    assert.equal(path,"tunnel-accounts");
    payload=JSON.parse(options.body);
    return {...context.accountsView,revision:"v2",accounts:[{username:"alice",disabled:true},{username:"bob",disabled:false}]};
  };
  await vm.runInContext('saveTunnelAccount({action:"update",username:"alice",password:"",disabled:true})',context);
  assert.equal(payload.revision,"v1");
  assert.equal(payload.password,"");
  assert.equal(vm.runInContext('tunnelAccountRows[1].password.value',context),"bob-unsaved-secret");
  assert.equal(vm.runInContext('tunnelAccountRows[0].enabled.checked',context),false);
  assert.equal(vm.runInContext('tunnelAccountsRevision',context),"v2");
  assert.match(elements.get("notice").textContent,/已保存并立即生效/);
});

test("tunnel account failures preserve drafts and never report success", async () => {
  const { context,elements }=await page();
  context.accountsView={enabled:true,revision:"old",accounts:[{username:"alice",disabled:false}]};
  vm.runInContext('state={authenticated:true,role:"server"}; renderTunnelAccounts(accountsView); tunnelAccountRows[0].password.value="unsaved-secret"',context);
  context.api=async()=>{throw new Error("客户端账号文件已变化，请刷新列表后重试")};
  await vm.runInContext('saveTunnelAccount({action:"update",username:"alice",password:"unsaved-secret"})',context);
  assert.equal(vm.runInContext('tunnelAccountRows[0].password.value',context),"unsaved-secret");
  assert.equal(vm.runInContext('tunnelAccountsRevision',context),"old");
  assert.equal(vm.runInContext('tunnelAccountRows[0].saveButton.disabled',context),false);
  assert.match(elements.get("notice").textContent,/刷新列表/);
});

test("tunnel account deletion needs confirmation and client pages never load server identities", async () => {
  const { context }=await page();
  context.accountsView={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false}]};
  vm.runInContext('state={authenticated:true,role:"server"}; renderTunnelAccounts(accountsView)',context);
  let calls=0;
  context.api=async()=>{calls++;return {enabled:true,revision:"v2",accounts:[]}};
  vm.runInContext('tunnelAccountRows[0].deleteButton.listeners.click()',context);
  assert.equal(calls,0);
  vm.runInContext('tunnelAccountRows[0].deleteButton.listeners.click()',context);
  await new Promise(setImmediate);
  assert.equal(calls,1);
  assert.equal(vm.runInContext('tunnelAccountRows.length',context),0);
  vm.runInContext('state.role="client"',context);
  await vm.runInContext('loadTunnelAccounts()',context);
  assert.equal(calls,1);
});

test("logout clears client-account secrets and ignores a delayed account list", async () => {
  const { context,elements }=await page();
  let finish;
  context.api=()=>new Promise(resolve=>{finish=resolve});
  vm.runInContext('state={authenticated:true,role:"server"}',context);
  const pending=vm.runInContext('loadTunnelAccounts()',context);
  elements.get("tunnel-account-secret").value="new-account-draft";
  vm.runInContext('epoch++;state={authenticated:false};renderSignedOut()',context);
  finish({enabled:true,revision:"late",accounts:[{username:"alice",disabled:false}]});
  await pending;
  assert.equal(elements.get("tunnel-account-secret").value,"");
  assert.equal(vm.runInContext('tunnelAccountRows.length',context),0);
  assert.equal(elements.get("tunnel-account-list").children.length,0);
});

test("first client account has editable inputs and creates and enables its JSON from the page", async () => {
  const { context,elements }=await page();
  context.setupView={enabled:false,can_create:true,revision:"config-v1",path:"/private/tunnel-accounts.json",accounts:[]};
  vm.runInContext('state={authenticated:true,role:"server"}; fields.push({key:"accounts-file",value:"",group:"代理与通道"}); renderConfigFields(fields,{},"server"); renderTunnelAccounts(setupView)',context);
  assert.equal(elements.get("tunnel-account-name").disabled,false);
  assert.equal(elements.get("tunnel-account-secret").disabled,false);
  assert.equal(elements.get("tunnel-account-add").disabled,false);
  assert.equal(elements.get("tunnel-accounts-reload").disabled,true);
  assert.match(elements.get("tunnel-account-add").textContent,/启用多账号/);
  vm.runInContext('configInputs.find(row=>row.key==="target").input.value="unsaved-other-target"; configInputs.find(row=>row.key==="target").input.listeners.input()',context);
  elements.get("tunnel-account-name").value="alice";
  elements.get("tunnel-account-secret").value="new-secret";
  let payload;
  context.api=async(_,options)=>{
    payload=JSON.parse(options.body);
    return {enabled:true,revision:"json-v1",config_changed:true,config_revision:"config-v2",path:"/private/tunnel-accounts.json",accounts:[{username:"alice",disabled:false}]};
  };
  await vm.runInContext('saveTunnelAccount({action:"create",username:"alice",password:"new-secret"})',context);
  assert.equal(payload.revision,"config-v1");
  assert.equal(vm.runInContext('revision',context),"config-v2");
  assert.equal(vm.runInContext('configInputs.find(row=>row.key==="accounts-file").input.value',context),"/private/tunnel-accounts.json");
  assert.equal(vm.runInContext('configInputs.find(row=>row.key==="target").input.value',context),"unsaved-other-target");
  assert.equal(elements.get("tunnel-account-secret").value,"");
  assert.equal(elements.get("tunnel-accounts-reload").disabled,false);
});

test("explicit disabled accounts show the reason while username and password stay editable", async () => {
  const { context,elements }=await page();
  context.setupView={enabled:false,can_create:false,setup_message:"命令行将 accounts-file 设为空，请移除此覆盖并重启后再新增账号",accounts:[]};
  vm.runInContext('renderTunnelAccounts(setupView)',context);
  assert.equal(elements.get("tunnel-account-name").disabled,false);
  assert.equal(elements.get("tunnel-account-secret").disabled,false);
  assert.equal(elements.get("tunnel-account-add").disabled,true);
  assert.match(elements.get("tunnel-accounts-help").textContent,/命令行/);
});


test("client credentials are editable, grouped, masked and saved together with CLI badges", async () => {
  const { context, elements } = await page();
  context.credentials = [
    {key:"username",value:"alice",group:"服务端连接认证",validation:{type:"username",max:"128"}},
    {key:"password",value:"__SGATE_KEEP_EXISTING_PASSWORD__",secret:true,group:"服务端连接认证",validation:{type:"password",min:"1",max:"1024"}},
  ];
  vm.runInContext('renderConfigFields(credentials, {cli_overrides:["username"]}, "client")', context);
  const username = vm.runInContext('configInputs.find(e => e.key === "username")', context);
  const password = vm.runInContext('configInputs.find(e => e.key === "password")', context);
  assert.equal(username.input.disabled, false);
  assert.equal(password.input.disabled, false);
  assert.equal(password.input.type, "password");
  assert.equal(password.input.value, "");
  const group = elements.get("config-fields").children.find(g => g.children[0].textContent === "服务端连接认证");
  assert.ok(group);
  assert.equal(group.children[1].children[0].children[0].textContent, "服务端账号 (username)");
  assert.equal(group.children[1].children[0].children[2].textContent, "命令行优先");
  assert.equal(vm.runInContext('JSON.stringify(configEdits())', context), "{}");
  username.input.value = "bad user";
  username.input.listeners.input();
  assert.match(username.input.validationMessage, /空白/);
  username.input.value = "bob";
  username.input.listeners.input();
  password.input.value = "bob-secret";
  password.input.listeners.input();
  let payload;
  context.api = async (_, options) => {
    if (options) { payload = JSON.parse(options.body); return {applied:true}; }
    return {fields:context.credentials,role:"client",revision:"saved"};
  };
  vm.runInContext('revision="before"; state.authenticated=true', context);
  await vm.runInContext('saveConfig(true)', context);
  assert.deepEqual(payload, {fields:{username:"bob",password:"bob-secret"},revision:"before",apply:true});
  assert.equal(vm.runInContext('configInputs.find(e => e.key === "password").input.value', context), "");
});

test("mapping credentials stay private across redraw/save, preserve markers, and can inherit common credentials", async () => {
  const {context} = await page();
  vm.runInContext('renderConfigFields([{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost/tunnel",username:"alice",password:"__SGATE_KEEP_EXISTING_PASSWORD__"}]}],{},"client");revision="before"',context);
  const entry=vm.runInContext('configInputs[0]',context);
  let row=entry.rows[0];
  assert.equal(row.auth.checked,true);
  assert.equal(row.password.type,"password");
  assert.equal(row.password.value,"");
  assert.equal(entry.read()[0].password,"__SGATE_KEEP_EXISTING_PASSWORD__");
  row.password.value="draft-secret"; row.password.listeners.input();
  entry.controls[0].listeners.click();
  assert.equal(entry.rows[0].password.value,"draft-secret");
  entry.rows[1].listen.value="127.0.0.1:9002";
  entry.rows[1].server.value="ws://localhost/tunnel";
  row=entry.rows[0];
  let request;
  context.api=async(_,options)=>{request=JSON.parse(options.body);return {revision:"after",live_applied:["proxies"],requires_restart:false}};
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.equal(request.proxies[0].username,"alice");
  assert.equal(request.proxies[0].password,"draft-secret");
  assert.equal(row.password.value,"");
  assert.equal(entry.read()[0].password,"__SGATE_KEEP_EXISTING_PASSWORD__");
  row.auth.checked=false;row.auth.listeners.change();
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.equal(request.proxies[0].username,undefined);
  assert.equal(request.proxies[0].password,undefined);
  row.auth.checked=true;row.auth.listeners.change();
  row.username.value="bob";row.username.listeners.input();
  assert.equal(entry.read()[0].password,undefined,"new blank password should inherit common credentials");
  row.password.value="x".repeat(1025);row.password.listeners.input();
  request=null;
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.equal(request,null,"invalid mapping credentials must not be submitted");
});

test("server accounts-file shows live status and single-row save preserves unrelated drafts", async () => {
  const {context,elements}=await page();
  vm.runInContext('renderConfigFields([{key:"accounts-file",value:"",group:"代理与通道",validation:{type:"file",live:true}},{key:"target",value:"localhost:8080",group:"代理与通道"}],{cli_overrides:["accounts-file"]},"server");revision="old"',context);
  const group=elements.get("config-fields").children[0];
  assert.match(group.children[1].children[0].children.at(-1).textContent,/即时生效.*命令行已覆盖/);
  vm.runInContext('configInputs[0].input.value="tunnel-accounts.json";configInputs[0].input.listeners.input();configInputs[1].input.value="localhost:8088";configInputs[1].input.listeners.input()',context);
  let payload;
  context.api=async(_,options)=>{payload=JSON.parse(options.body);return {revision:"new",live_applied:["accounts-file"],requires_restart:false,runtime:{cli_overrides:["accounts-file"]}}};
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.deepEqual(payload,{fields:{"accounts-file":"tunnel-accounts.json"},revision:"old",apply:false});
  assert.equal(vm.runInContext('configInputs[1].input.value',context),"localhost:8088");
  assert.equal(vm.runInContext('configInputs[1].dirty',context),true);
  assert.match(elements.get("notice").textContent,/无需重启代理/);
  assert.match(elements.get("notice").textContent,/命令行覆盖项仍使用启动值/);
});

test("account reverse mappings render, edit and save through the row button", async () => {
  const {context}=await page();
  context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:[{listen:"127.0.0.1:10022",target:"127.0.0.1:22"},{listen:"[::1]:18080",target:"intranet.example:8080"}]}]};
  vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
  let row=vm.runInContext('tunnelAccountRows[0]',context);
  assert.equal(row.reverse.rows.length,2);
  assert.equal(row.reverse.rows[1].target.value,"intranet.example:8080");
  assert.equal(row.saveButton.disabled,true);
  row.reverse.rows[0].target.value="192.168.1.20:22";
  row.reverse.rows[0].target.listeners.input();
  assert.equal(row.saveButton.disabled,false);
  let payload;
  context.api=async(_,options)=>{payload=JSON.parse(options.body);return {...context.view,revision:"v2",accounts:[{username:"alice",disabled:false,reverse_mappings:payload.reverse_mappings}]}};
  await row.saveButton.listeners.click();
  assert.deepEqual(payload,{action:"update",username:"alice",password:"",disabled:false,revision:"v1",reverse_mappings:[{listen:"127.0.0.1:10022",target:"192.168.1.20:22"},{listen:"[::1]:18080",target:"intranet.example:8080"}]});
  row=vm.runInContext('tunnelAccountRows[0]',context);
  assert.equal(row.saveButton.disabled,true);
  assert.equal(row.password.value,"");
});

test("removing all reverse mappings sends an explicit empty array and locks controls during save", async () => {
  const {context}=await page();
  context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:22"}]}]};
  vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
  const row=vm.runInContext('tunnelAccountRows[0]',context);
  row.reverse.rows[0].removeButton.listeners.click();
  assert.equal(row.reverse.rows.length,0);
  assert.equal(row.saveButton.disabled,false);
  let payload,finish;
  context.api=(_,options)=>{payload=JSON.parse(options.body);return new Promise(resolve=>{finish=resolve})};
  const pending=row.saveButton.listeners.click();
  assert.deepEqual(payload.reverse_mappings,[]);
  assert.equal(row.reverse.addButton.disabled,true);
  assert.equal(vm.runInContext('tunnelAccountCreateMappings.addButton.disabled',context),true);
  row.reverse.addButton.listeners.click();
  assert.equal(row.reverse.rows.length,0);
  finish({enabled:true,revision:"v2",accounts:[{username:"alice",disabled:false}]});
  await pending;
  assert.equal(vm.runInContext('tunnelAccountRows[0].reverse.rows.length',context),0);
  assert.equal(vm.runInContext('tunnelAccountRows[0].saveButton.disabled',context),true);
});

test("reverse mapping validation blocks incomplete, duplicate and invalid addresses in both languages", async () => {
  const {context,elements}=await page();
  elements.get("traffic-chart").clientWidth=0;
  context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false},{username:"bob",disabled:false,reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:22"}]}]};
  vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
  const account=vm.runInContext('tunnelAccountRows[0]',context);
  account.reverse.addButton.listeners.click();
  const row=account.reverse.rows[0];
  let calls=0;context.api=async()=>{calls++;throw new Error("must not submit")};
  for(const language of ["zh-CN","en"]){
    vm.runInContext(`sgateI18n.setLanguage(${JSON.stringify(language)})`,context);
    for(const [listen,target] of [["",""],["localhost:10023","localhost:22"],["127.0.0.1:0","localhost:22"],["127.0.0.1:65536","localhost:22"],["127.0.0.1:010023","localhost:22"],["127.0.0.1:10023",""],["127.0.0.1:10023","http://localhost:80"],["127.0.0.1:10023","localhost:80\n"],["127.0.0.1:10022","localhost:22"]]){
      row.listen.value=listen;row.target.value=target;
      await account.saveButton.listeners.click();
      assert.ok(row.listen.validationMessage||row.target.validationMessage,`${listen} / ${target}`);
      if(language==="en")assert.doesNotMatch(row.listen.validationMessage+row.target.validationMessage,/[\p{Script=Han}]/u);
    }
  }
  assert.equal(calls,0);
  row.listen.value="127.0.0.1:10023";row.target.value="localhost:22";
  account.reverse.addButton.listeners.click();
  const duplicate=account.reverse.rows[1];duplicate.listen.value=row.listen.value;duplicate.target.value="localhost:80";
  await account.saveButton.listeners.click();
  assert.match(duplicate.listen.validationMessage,/already used/);
  assert.equal(calls,0);
  for(const listen of ["127.0.0.1:1","0.0.0.0:65535","[::1]:10023","[::]:10023"]){
    context.address=listen;
    assert.equal(vm.runInContext('reverseMappingAddressError(address,true)',context),"");
  }
});

test("mapping drafts survive other account saves, errors and language switches", async () => {
  const {context,elements}=await page();elements.get("traffic-chart").clientWidth=0;
  context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false},{username:"bob",disabled:false,reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:22"}]}]};
  vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
  let bob=vm.runInContext('tunnelAccountRows[1]',context);
  bob.reverse.rows[0].target.value="192.168.1.20:22";bob.reverse.rows[0].target.listeners.input();
  vm.runInContext('tunnelAccountCreateMappings.addButton.listeners.click();tunnelAccountCreateMappings.rows[0].listen.value="127.0.0.1:10080"',context);
  context.api=async()=>({...context.view,revision:"v2"});
  await vm.runInContext('saveTunnelAccount({action:"update",username:"alice",password:"new-secret"})',context);
  bob=vm.runInContext('tunnelAccountRows[1]',context);
  assert.equal(bob.reverse.rows[0].target.value,"192.168.1.20:22");
  assert.equal(bob.saveButton.disabled,false);
  assert.equal(vm.runInContext('tunnelAccountCreateMappings.rows[0].listen.value',context),"127.0.0.1:10080");
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.equal(bob.reverse.rows[0].target.value,"192.168.1.20:22");
  context.api=async()=>{throw new Error("账号未生效，已恢复原账号文件")};
  await bob.saveButton.listeners.click();
  assert.equal(bob.reverse.rows[0].target.value,"192.168.1.20:22");
  assert.equal(bob.reverse.rows[0].target.disabled,false);
  assert.equal(bob.saveButton.disabled,false);
  assert.equal(vm.runInContext('tunnelAccountsRevision',context),"v2");
  assert.match(elements.get("notice").textContent,/failed/);
});

test("new accounts can configure reverse mappings atomically and logout clears the editor", async () => {
  const {context,elements}=await page();
  context.view={enabled:false,can_create:true,revision:"setup-v1",accounts:[]};
  vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view);tunnelAccountCreateMappings.addButton.listeners.click()',context);
  elements.get("tunnel-account-name").value="alice";elements.get("tunnel-account-secret").value="new-secret";
  const editor=vm.runInContext('tunnelAccountCreateMappings',context);
  editor.rows[0].listen.value="127.0.0.1:10022";editor.rows[0].target.value="localhost:22";
  let payload;
  context.api=async(_,options)=>{payload=JSON.parse(options.body);return{enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:payload.reverse_mappings}]}};
  elements.get("tunnel-account-create").listeners.submit({preventDefault(){}});
  await new Promise(setImmediate);
  assert.deepEqual(payload.reverse_mappings,[{listen:"127.0.0.1:10022",target:"localhost:22"}]);
  assert.equal(payload.action,"create");assert.equal(payload.revision,"setup-v1");
  assert.equal(vm.runInContext('tunnelAccountCreateMappings.rows.length',context),0);
  assert.equal(vm.runInContext('tunnelAccountRows[0].reverse.rows.length',context),1);
  vm.runInContext('epoch++;state={authenticated:false};renderSignedOut()',context);
  assert.equal(vm.runInContext('tunnelAccountCreateMappings',context),null);
  assert.equal(elements.get("tunnel-account-create-mappings").children.length,0);
});

test("reverse mapping editors cap additions at 256 and retain saved mappings on password-only edits", async () => {
  const {context}=await page();
  context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:22"}]}]};
  vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
  const row=vm.runInContext('tunnelAccountRows[0]',context);
  row.password.value="password-draft";
  context.view.accounts[0].reverse_mappings[0].target="192.168.1.20:22";
  vm.runInContext('renderTunnelAccounts(view)',context);
  assert.equal(vm.runInContext('tunnelAccountRows[0].reverse.rows[0].target.value',context),"192.168.1.20:22");
  const editor=vm.runInContext('tunnelAccountCreateMappings',context);
  for(let i=0;i<256;i++)editor.add({listen:`127.0.0.1:${10000+i}`,target:"localhost:22"});
  assert.equal(editor.rows.length,256);assert.equal(editor.addButton.disabled,true);
  editor.addButton.listeners.click();assert.equal(editor.rows.length,256);
});

test("client mappings deny reverse proxy by default and require independent opt-in", async () => {
  const {context,elements}=await page();elements.get("traffic-chart").clientWidth=0;
  context.mappingFields=[{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[
    {listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel"},
    {listen:"127.0.0.1:9002",server:"ws://localhost:8081/tunnel",allow_reverse:true}
  ]}];
  vm.runInContext('state={authenticated:true,role:"client"};renderConfigFields(mappingFields,{},"client");revision="v1"',context);
  const entry=vm.runInContext('configInputs[0]',context);
  assert.equal(entry.rows[0].allowReverse.checked,false);
  assert.equal(entry.rows[1].allowReverse.checked,true);
  assert.equal(entry.saveButton.disabled,true);
  entry.rows[0].allowReverse.checked=true;entry.rows[0].allowReverse.listeners.change();
  assert.equal(entry.saveButton.disabled,false);
  let payload,finish;
  context.api=(_,options)=>{payload=JSON.parse(options.body);return new Promise(resolve=>{finish=resolve})};
  const pending=vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.equal(payload.proxies[0].allow_reverse,true);
  assert.equal(payload.proxies[1].allow_reverse,true);
  assert.equal(entry.rows[0].allowReverse.disabled,true);
  finish({revision:"v2"});await pending;
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.equal(entry.rows[0].allowReverse.checked,true);
  // Adding a mapping must not inherit the preceding mapping's consent.
  entry.controls[0].listeners.click();
  assert.equal(entry.rows[2].allowReverse.checked,false);
  assert.equal(entry.rows[0].allowReverse.checked,true);
});

test("client mapping reverse permission can be revoked and failed saves preserve consent drafts", async () => {
  const {context}=await page();
  context.mappingFields=[{key:"proxies",kind:"proxies",group:"代理与通道",mappings:[{listen:"127.0.0.1:9001",server:"ws://localhost:8081/tunnel",allow_reverse:true}]}];
  vm.runInContext('state={authenticated:true,role:"client"};renderConfigFields(mappingFields,{},"client");revision="v1"',context);
  const entry=vm.runInContext('configInputs[0]',context);
  entry.rows[0].allowReverse.checked=false;entry.rows[0].allowReverse.listeners.change();
  let payload;
  context.api=async(_,options)=>{payload=JSON.parse(options.body);throw new Error("save failed")};
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.notEqual(payload.proxies[0].allow_reverse,true);
  assert.equal(entry.rows[0].allowReverse.checked,false);
  assert.equal(entry.rows[0].allowReverse.disabled,false);
  assert.equal(entry.dirty,true);
  context.api=async(_,options)=>{payload=JSON.parse(options.body);return {revision:"v2"}};
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.equal(entry.dirty,false);
  assert.equal(entry.rows[0].allowReverse.checked,false);
});

test("managed reverse account save synchronizes listeners and restarts the server while preserving drafts", async () => {
  const {context,elements}=await page();
  context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:[]}]};
  vm.runInContext('state={authenticated:true,role:"server"};renderConfigFields([{key:"master_service",value:"|1080",group:"监听"},{key:"target",value:"localhost:80",group:"代理与通道"}],{},"server");revision="old";configInputs[1].input.value="keep-draft";configInputs[1].input.listeners.input();renderTunnelAccounts(view)',context);
  const calls=[];
  context.renderRuntime=()=>{};
  context.waitForServiceRestart=async(pid,listeners)=>{
    assert.equal(pid,101);assert.deepEqual(listeners,[":1080","127.0.0.1:10022"]);
    return {revision:"new",runtime:{pid:102,running:true}};
  };
  context.api=async(route,options)=>{
    calls.push(route);
    if(route==="tunnel-accounts") return {...context.view,revision:"v2",listeners_changed:true,config_revision:"saved",synced_fields:{master_service:"|1080, 127.0.0.1|10022"},service_restart_required:true,runtime:{pid:101,pending_listeners:[":1080","127.0.0.1:10022"]}};
    assert.equal(route,"restart-service");assert.equal(JSON.parse(options.body).expected_pid,101);
    // The old process may exit before returning the restart response.
    throw new Error("connection reset");
  };
  await vm.runInContext('saveTunnelAccount({action:"update",username:"alice",reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:22"}]})',context);
  assert.deepEqual(calls,["tunnel-accounts","restart-service"]);
  assert.equal(vm.runInContext('configInputs[0].input.value',context),"|1080, 127.0.0.1|10022");
  assert.equal(vm.runInContext('configInputs[1].input.value',context),"keep-draft");
  assert.equal(vm.runInContext('configInputs[1].dirty',context),true);
  assert.equal(vm.runInContext('revision',context),"new");
  assert.match(elements.get("notice").textContent,/反向映射已生效，服务端.*监听端口已核对/);
  assert.equal(vm.runInContext('serviceRestarting || tunnelAccountsBusy',context),false);
});

test("failed server restart preserves saved reverse mappings and never reports them active",async()=>{
 const {context,elements}=await page();
 context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:[]}]};
 vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
 context.renderRuntime=()=>{};
 context.api=async(route)=>{
  if(route==="tunnel-accounts")return {...context.view,revision:"v2",service_restart_required:true,runtime:{pid:101}};
  throw Object.assign(new Error("stop script failed"),{status:409});
 };
 await vm.runInContext('saveTunnelAccount({action:"update",username:"alice"})',context);
 assert.equal(vm.runInContext('tunnelAccountsRevision',context),"v2");
 assert.match(elements.get("notice").textContent,/stop script failed/);
 assert.doesNotMatch(elements.get("notice").textContent,/已生效/);
 assert.equal(vm.runInContext('serviceRestarting || tunnelAccountsBusy',context),false);
});

test("reverse listeners reject WebSocket service ports across bind IPs in both languages",async()=>{
 const {context}=await page();
 context.drawChart=()=>{};
 context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:true,reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:22"}]}]};
 vm.runInContext('state={authenticated:true,role:"server"};renderRuntime({websocket_listeners:["127.0.0.1:1080","[::1]:8081"]});renderTunnelAccounts(view)',context);
 let calls=0;context.api=async()=>{calls++;throw new Error("must not save invalid mapping")};
 for(const language of ["zh","en"]){
  vm.runInContext(`sgateI18n.setLanguage("${language}")`,context);
  const account=vm.runInContext('tunnelAccountRows[0]',context),row=account.reverse.rows[0];
  for(const listen of ["127.0.0.1:1080","127.0.0.2:1080","0.0.0.0:1080","[::]:1080","[::1]:8081"]){
   row.listen.value=listen;row.listen.listeners.input();
   await account.saveButton.listeners.click();
   assert.match(row.listen.validationMessage,/WebSocket/);
   assert.match(row.errors.listen.textContent,/WebSocket/);
   if(language==="en")assert.doesNotMatch(row.listen.validationMessage,/[\p{Script=Han}]/u);
  }
  row.listen.value="127.0.0.1:10022";row.listen.listeners.input();
  assert.equal(row.listen.validationMessage,"");
 }
 assert.equal(calls,0);
});

test("reverse TLS defaults off, supports tunnel or independent certificates, and preserves failed drafts",async()=>{
 const {context}=await page();context.drawChart=()=>{};
 context.view={enabled:true,revision:"v1",accounts:[{username:"alice",disabled:false,reverse_mappings:[{listen:"127.0.0.1:10022",target:"localhost:443"}]}]};
 vm.runInContext('state={authenticated:true,role:"server"};renderTunnelAccounts(view)',context);
 let account=vm.runInContext('tunnelAccountRows[0]',context),row=account.reverse.rows[0];
 assert.equal(row.listenTLS.checked,false);assert.equal(row.targetTLS.checked,false);assert.equal(row.reuseCert.checked,true);
 row.listenTLS.checked=true;row.listenTLS.listeners.change();row.targetTLS.checked=true;row.targetTLS.listeners.change();
 let payload;context.api=async(_,options)=>{payload=JSON.parse(options.body);return {...context.view,revision:"v2",accounts:[{username:"alice",disabled:false,reverse_mappings:payload.reverse_mappings}]}};
 await account.saveButton.listeners.click();
 assert.deepEqual(payload.reverse_mappings,[{listen:"127.0.0.1:10022",target:"localhost:443",listen_tls:true,target_tls:true}]);
 account=vm.runInContext('tunnelAccountRows[0]',context);row=account.reverse.rows[0];
 row.reuseCert.checked=false;row.reuseCert.listeners.change();
 let calls=0;context.api=async()=>{calls++;throw new Error("must not save incomplete certificates")};
 await account.saveButton.listeners.click();assert.equal(calls,0);assert.ok(row.tlsCert.validationMessage);assert.ok(row.tlsKey.validationMessage);
 row.tlsCert.value="/srv/cert.pem";row.tlsKey.value="/srv/key.pem";row.tlsCert.listeners.input();row.tlsKey.listeners.input();
 let finish;context.api=(_,options)=>{payload=JSON.parse(options.body);return new Promise((resolve,reject)=>{finish=reject})};
 const pending=account.saveButton.listeners.click();
 assert.equal(row.listenTLS.disabled,true);assert.equal(row.targetTLS.disabled,true);assert.equal(row.tlsKey.disabled,true);
 assert.deepEqual(payload.reverse_mappings,[{listen:"127.0.0.1:10022",target:"localhost:443",listen_tls:true,listen_tls_cert:"/srv/cert.pem",listen_tls_key:"/srv/key.pem",target_tls:true}]);
 finish(new Error("bad certificate"));await pending;
 assert.equal(row.tlsCert.value,"/srv/cert.pem");assert.equal(row.tlsKey.disabled,false);
 vm.runInContext('sgateI18n.setLanguage("en")',context);
 assert.equal(row.targetTLS.checked,true);
 row.reuseCert.checked=true;row.reuseCert.listeners.change();
 assert.equal(row.tlsKey.disabled,true);
 assert.equal(account.reverse.read()[0].listen_tls_cert,undefined);
 row.listenTLS.checked=false;row.listenTLS.listeners.change();row.targetTLS.checked=false;row.targetTLS.listeners.change();
 assert.deepEqual(JSON.parse(JSON.stringify(account.reverse.read())),[{listen:"127.0.0.1:10022",target:"localhost:443"}]);
});

 test("QUIC endpoint validation requires an explicit UDP port", async () => {
 const {context} = await page();
 for (const value of ["quic://example.com:8443/tunnel", "quic://[::1]:443/tunnel?addr=localhost:80"]) {
  context.quicTestURL = value;
  assert.doesNotThrow(() => vm.runInContext("configURL(quicTestURL)", context));
 }
 for (const value of ["quic://example.com/tunnel", "quic://example.com:0/tunnel", "quic://user:pass@example.com:443/tunnel"]) {
  context.quicTestURL = value;
  assert.throws(() => vm.runInContext("configURL(quicTestURL)", context));
 }
 });

test("QUIC transport metrics distinguish packet traffic, RTT and application replay", async () => {
  const { context } = await page();
  context.drawChart = () => {};
  assert.equal(vm.runInContext("quicObservationText({})", context), "");
  context.quicSample = {quic: {connections_total: 3, active_connections: 2, max_smoothed_rtt_ms: 12.345, lost_packets: 7, packet_tx_bytes: 4096, packet_rx_bytes: 2048, application_replay_bytes: 1024}};
  const zh = vm.runInContext("quicObservationText(quicSample)", context);
  assert.match(zh, /12\.35 ms/);
  assert.match(zh, /丢包判定累计：7/);
  vm.runInContext('sgateI18n.setLanguage("en")', context);
  const en = vm.runInContext("quicObservationText(quicSample)", context);
  assert.match(en, /Packets declared lost: 7/);
  assert.match(en, /Application replay:/);
});

test("degraded transport health remains distinct from a running TCP service", async () => {
  const {context,elements}=await page();
  context.runtimeSample={running:true,healthy:false,generation:1,listen:"127.0.0.1:8081",quic:{enabled:true,healthy:false}};
  vm.runInContext("renderRuntime(runtimeSample)",context);
  assert.match(elements.get("runtime-state").textContent,/降级/);
});

test("TCP and QUIC curves use independent counters, IP filtering and protocol selection", async () => {
  const { context, elements } = await page();
  context.before = {time_ms:1000,tx_bytes:100,rx_bytes:100,
    transports:{tcp:{tx_bytes:60,rx_bytes:80},quic:{tx_bytes:40,rx_bytes:20}}};
  context.after = {time_ms:3000,tx_bytes:300,rx_bytes:500,
    transports:{tcp:{tx_bytes:100,rx_bytes:200},quic:{tx_bytes:200,rx_bytes:300}}};
  const rates = JSON.parse(vm.runInContext("JSON.stringify(trafficRates(after,before))",context));
  assert.equal(rates.tcpTX,20);
  assert.equal(rates.tcpRX,60);
  assert.equal(rates.quicTX,80);
  assert.equal(rates.quicRX,140);
  assert.equal(rates.tcpTX+rates.quicTX,rates.tx);
  assert.equal(rates.tcpRX+rates.quicRX,rates.rx);
  vm.runInContext("points=[trafficRates(after,before)]",context);
  assert.deepEqual(JSON.parse(vm.runInContext("JSON.stringify(chartMetric().keys)",context)),["tcpTX","tcpRX","quicTX","quicRX"]);
  vm.runInContext("renderChartSeries(chartMetric())",context);
  assert.equal(elements.get("traffic-quic-legend").hidden,false);
  assert.equal(elements.get("traffic-legend-label-0").textContent,"TCP 发送");
  assert.equal(elements.get("traffic-legend-label-2").textContent,"QUIC 发送");
  elements.get("traffic-transport").value="quic";
  assert.deepEqual(JSON.parse(vm.runInContext("JSON.stringify(chartMetric().keys)",context)),["quicTX","quicRX"]);
  vm.runInContext("renderChartSeries(chartMetric())",context);
  assert.equal(elements.get("traffic-quic-legend").hidden,true);
  elements.get("traffic-transport").value="tcp";
  assert.deepEqual(JSON.parse(vm.runInContext("JSON.stringify(chartMetric().keys)",context)),["tcpTX","tcpRX"]);
  elements.get("traffic-ip").value="127.0.0.1";
  vm.runInContext('points[0].byIP={"127.0.0.1":{...points[0],tcpTX:7,quicTX:9}}',context);
  assert.equal(vm.runInContext("chartSamples()[0].tcpTX",context),7);
  assert.equal(vm.runInContext("chartSamples()[0].quicTX",context),9);
  assert.equal(vm.runInContext("trafficRates({...after,transports:{tcp:{tx_bytes:1}}},before).tcpTX",context),null);
  assert.equal(vm.runInContext("trafficRates({...after,transports:undefined},before).quicTX",context),undefined);
});

test("combined transport chart draws four colors and shows all four hover rates", async () => {
  const {context,elements}=await page();
  const canvas=context.document.getElementById("traffic-chart"),colors=[];
  const drawing={measureText(value){return {width:value.length*6}},scale(){},setLineDash(){},beginPath(){},moveTo(){},lineTo(){},stroke(){colors.push(this.strokeStyle)},closePath(){},fill(){},fillText(){},arc(){},createLinearGradient(){return {addColorStop(){}}}};
  canvas.clientWidth=900;canvas.clientHeight=250;canvas.getContext=()=>drawing;
  const tooltip=context.document.getElementById("traffic-tooltip");
  tooltip.style={};tooltip.offsetWidth=230;tooltip.offsetHeight=150;
  vm.runInContext('points=[{time_ms:60000,tcpTX:10,tcpRX:20,quicTX:30,quicRX:40}];chartPointer={x:868,y:100};drawChart()',context);
  for(const color of ["#087e68","#5a83d7","#d07818","#9455c8"])assert.ok(colors.includes(color),color);
  assert.equal(tooltip.hidden,false);
  assert.equal(elements.get("traffic-tooltip-tx").textContent,"10 B/s");
  assert.equal(elements.get("traffic-tooltip-rx").textContent,"20 B/s");
  assert.equal(elements.get("traffic-tooltip-quic-tx").textContent,"30 B/s");
  assert.equal(elements.get("traffic-tooltip-quic-rx").textContent,"40 B/s");
  elements.get("traffic-transport").value="quic";
  colors.length=0;
  vm.runInContext("drawChart()",context);
  assert.equal(elements.get("traffic-tooltip-quic-tx-row").hidden,true);
  assert.equal(elements.get("traffic-tooltip-tx").textContent,"30 B/s");
  assert.equal(elements.get("traffic-legend-dot-0").className,"quic-tx-dot");
  assert.ok(colors.includes("#d07818"));
  assert.ok(!colors.includes("#087e68"));
});


test("noise form explains QUIC per-second units independently of WS bursts", async () => {
  const { context, elements } = await page();
  context.rateField = {key:"noise-max-bytes",value:"1M",group:"代理与通道",validation:{type:"bytes",min:"0",max:"10485760",hint:""}};
  vm.runInContext('renderConfigFields([rateField],{},"server")', context);
  const row=elements.get("config-fields").children[0].children[1];
  assert.match(row.children[0].children[1].textContent,/QUIC 为每秒/);
  assert.match(row.children[0].children[1].textContent,/WS\/WSS 为每批/);
  context.statusNoise={mode:"fixed",interval:"1s",min_bytes:1048576,max_bytes:1048576,traffic:true,idle:true,empty:true};
  vm.runInContext('renderRuntime({running:true,noise:statusNoise})', context);
  assert.match(elements.get("runtime-state").textContent,/WS 每批 \/ QUIC 每秒/);
});

test("VPN status and IP bandwidth use independent counters and survive a VPN restart", async () => {
  const { context } = await page();
  const result = vm.runInContext(`JSON.stringify(trafficRates(
    {time_ms:2000,tx_bytes:10,rx_bytes:20,health:{vpn:{stats:{tx_ip_bytes:4096,rx_ip_bytes:8192}}}},
    {time_ms:1000,tx_bytes:10,rx_bytes:20,health:{vpn:{stats:{tx_ip_bytes:1024,rx_ip_bytes:2048}}}}
  ))`, context);
  const rates = JSON.parse(result);
  assert.equal(rates.vpnTX, 3072);
  assert.equal(rates.vpnRX, 6144);
  assert.equal(rates.tx, 0);
  const status = vm.runInContext('vpnObservationText({enabled:true,state:"failed",last_error:"permission denied",stats:{}})',context);
  assert.match(status,/permission denied/);
  assert.doesNotMatch(status,/undefined/);
  assert.equal(vm.runInContext('trafficRates({time_ms:2000,tx_bytes:0,rx_bytes:0,health:{vpn:{stats:{tx_ip_bytes:0}}}},{time_ms:1000,tx_bytes:0,rx_bytes:0,health:{vpn:{stats:{tx_ip_bytes:100}}}}).vpnTX',context), null);
});

test("overview combines proxy, VPN IP and VPN padding without a rate spike on VPN restart", async () => {
  const { context, elements } = await page();
  context.before = { time_ms: 1000, tx_bytes: 100, rx_bytes: 200,
    health: { vpn: { enabled: true, generation: "old", stats: {
      tx_ip_bytes: 1000, rx_ip_bytes: 2000, noise_tx_bytes: 50, noise_rx_bytes: 80,
    } } } };
  context.after = { time_ms: 2000, tx_bytes: 110, rx_bytes: 220,
    health: { vpn: { enabled: true, generation: "old", stats: {
      tx_ip_bytes: 1100, rx_ip_bytes: 2200, noise_tx_bytes: 55, noise_rx_bytes: 88,
    } } } };
  const totals = JSON.parse(vm.runInContext("JSON.stringify(trafficTotals(after))", context));
  assert.deepEqual(totals, { tx: 1265, rx: 2508 });
  const rates = JSON.parse(vm.runInContext("JSON.stringify(trafficRates(after, before))", context));
  assert.equal(rates.totalTX, 115);
  assert.equal(rates.totalRX, 228);
  assert.equal(rates.tx, 10);
  vm.runInContext('points = [trafficRates(after, before)]; $("traffic-metric").value = "total"', context);
  assert.equal(vm.runInContext("chartMetric().keys.join(',')", context), "tx,rx");
  elements.get("traffic-source").value = "vpn";
  assert.equal(vm.runInContext("chartMetric().keys.join(',')", context), "vpnTotalTX,vpnTotalRX");
  assert.equal(rates.vpnTotalTX, 105);
  assert.equal(rates.vpnTotalRX, 208);
  elements.get("traffic-ip").value = "127.0.0.1";
  vm.runInContext("renderTrafficScope()", context);
  assert.equal(elements.get("traffic-ip").hidden, true);
  assert.equal(elements.get("traffic-transport").hidden, true);
  assert.equal(vm.runInContext("chartSamples().length", context), 1);
  elements.get("traffic-metric").value = "business";
  assert.equal(vm.runInContext("chartMetric().keys.join(',')", context), "vpnTX,vpnRX");
  elements.get("traffic-source").value = "proxy";
  vm.runInContext("renderTrafficScope()", context);
  assert.equal(elements.get("traffic-ip").hidden, false);
  assert.equal(elements.get("traffic-transport").hidden, true);
  assert.equal(vm.runInContext("chartMetric().keys.join(',')", context), "businessTX,businessRX");

  context.after.health.vpn.generation = "new";
  const restarted = JSON.parse(vm.runInContext("JSON.stringify(trafficRates(after, before))", context));
  assert.equal(restarted.totalTX, 10);
  assert.equal(restarted.totalRX, 20);
});

test("VPN-only configuration displays saved mappings read-only and respects CLI overrides", async () => {
  const {context} = await page();
  vm.runInContext('fields=[{key:"vpn-mode",value:"only",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}}]; renderConfigFields(fields,{},"client")', context);
  assert.equal(vm.runInContext('configInputs.find(row=>row.key==="proxies").controls[0].disabled',context),true);
  vm.runInContext('renderConfigFields([{key:"vpn-mode",value:"disabled",group:"独立 VPN"}],{cli_overrides:["vpn-mode"],vpn_mode:"only"},"client")',context);
  assert.equal(vm.runInContext('configInputs.find(row=>row.key==="proxies").readOnly',context),true);
  vm.runInContext(`renderConfigFields([
    {key:"vpn-mode",value:"only",group:"独立 VPN"},
    {key:"proxies",kind:"proxies",group:"代理与通道",mappings:[
      {listen:"127.0.0.1:2900",server:"quic://example.com:1080/tunnel",addr:"127.0.0.1:2900",username:"test",password:"__SGATE_KEEP_EXISTING_PASSWORD__",allow_reverse:true},
      {listen:"127.0.0.1:9000",server:"wss://127.0.0.1:8081/tunnel"}
    ]}
  ],{},"client"); setConfigBusy(false)`,context);
  const mappings = vm.runInContext('configInputs.find(row=>row.key==="proxies")',context);
  assert.equal(mappings.rows.length,2);
  assert.equal(mappings.rows[0].username.value,"test");
  assert.equal(mappings.rows[0].password.value,"");
  assert.equal(mappings.rows[0].allowReverse.checked,true);
  assert.ok(mappings.controls.every(control=>control.disabled));
});

test("VPN-only form can save without a proxy upstream or backend", async () => {
  const {context} = await page();
  vm.runInContext(`renderConfigFields([
    {key:"vpn-mode",value:"only",group:"独立 VPN"},
    {key:"vpn-server",value:"quic://vpn.example.com:8444/vpn",group:"独立 VPN",validation:{type:"url"}},
    {key:"server",value:"",group:"代理与通道",validation:{type:"url"}},
    {key:"target",value:"",group:"代理与通道",validation:{type:"address",required:true}}
  ],{},"client")`,context);
  assert.equal(vm.runInContext('validateConfigForm(null,false)',context),true);
  assert.equal(vm.runInContext('configRelationErrors({"vpn-mode":"both","vpn-server":""}).has("vpn-server")',context),true);
});

test("VPN mode can be saved as a draft on an unsupported platform and is blocked when applying", async () => {
  const {context}=await page();
  vm.runInContext(`renderConfigFields([{key:"vpn-mode",value:"disabled",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}}],{vpn_support:{supported:false,os:"darwin",reason:"独立 VPN 服务端仅支持 Linux，当前系统无法启用。"}},"server"); configInputs[0].input.value="both";configInputs[0].input.listeners.input()`,context);
  let calls=0;context.api=async()=>{calls++;return {revision:"r2",requires_restart:true}};
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.equal(calls,1);
  assert.equal(vm.runInContext('configInputs[0].input.value',context),"both");
  assert.equal(vm.runInContext('validateConfigForm(null,true,true)',context),false);
  assert.match(vm.runInContext('configInputs[0].error.textContent',context),/Linux/);
});

test("VPN save failures show field-specific server reasons without discarding drafts", async () => {
  const {context,elements}=await page();
  vm.runInContext(`renderConfigFields([{key:"vpn-mode",value:"disabled",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}}],{},"server");configInputs[0].input.value="both";configInputs[0].input.listeners.input();revision="r1"`,context);
  context.api=async()=>{const error=new Error("Cannot enable VPN: client-only options");error.fieldErrors={"vpn-mode":"Remove vpn-server from server configuration"};throw error};
  await vm.runInContext('saveConfigField(configInputs[0])',context);
  assert.match(vm.runInContext('configInputs[0].error.textContent',context),/vpn-server/);
  assert.equal(vm.runInContext('configInputs[0].error.hidden',context),false);
  assert.equal(vm.runInContext('revision',context),"r1");
  assert.equal(vm.runInContext('configInputs[0].input.value',context),"both");
  assert.equal(vm.runInContext('configInputs[0].input.disabled',context),false);
  assert.match(elements.get("notice").textContent,/Cannot enable/);
  await vm.runInContext('saveConfig(true)',context);
  assert.match(vm.runInContext('configInputs[0].error.textContent',context),/vpn-server/);
});

test("API retains structured configuration field errors", async () => {
  const {context}=await page();
  context.fetch=async()=>({ok:false,status:400,json:async()=>({error:"Cannot enable VPN",field_errors:{"vpn-mode":"Linux required"}})});
  await assert.rejects(vm.runInContext('api("config",{method:"PUT",body:"{}"})',context), error=>error.status===400&&error.fieldErrors["vpn-mode"]==="Linux required");
});

test("macOS server VPN mode is editable when backend advertises support", async () => {
  const {context}=await page();
  vm.runInContext(`renderConfigFields([{key:"vpn-mode",value:"disabled",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}}],{vpn_support:{supported:true,os:"darwin"}},"server");configInputs[0].input.value="both";configInputs[0].input.listeners.input()`,context);
  assert.equal(vm.runInContext('validateConfigForm(null,false)',context),true);
  assert.equal(vm.runInContext('configInputs[0].error.hidden',context),true);
});

async function vpnProbePage() {
  const p=await page();
  vm.runInContext(`renderConfigFields([
    {key:"vpn-mode",value:"disabled",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}},
    {key:"vpn-mtu",value:"1280",group:"独立 VPN",validation:{type:"integer"}},
    {key:"vpn-server",value:"quic://vpn.example.com:8444/vpn",group:"独立 VPN",validation:{type:"url"}}
  ],{},"client");var vpnModeRow=configInputs.find(row=>row.key==="vpn-mode"),vpnServerRow=configInputs.find(row=>row.key==="vpn-server")`,p.context);
  return p;
}
test("VPN connection button tests unsaved values and displays results without saving", async () => {
  const {context,elements}=await vpnProbePage();
  const vpnGroup = elements.get("config-fields").children.find(group => group.configSection === "vpn");
  const modeRow = configRow(vpnGroup,"vpn-mode"), serverRow = configRow(vpnGroup,"vpn-server");
  assert.equal(modeRow.children[1].children[0],vm.runInContext('vpnModeRow.input',context));
  assert.equal(serverRow.children[1].children[0],vm.runInContext('vpnServerRow.input',context));
  const [save, probe] = serverRow.children[2].children;
  assert.equal(save,vm.runInContext('vpnServerRow.saveButton',context));
  assert.equal(probe,vm.runInContext('vpnProbeState.button',context));
  assert.match(probe.innerHTML,/<svg/);
  assert.equal(probe.title,"测试 VPN 连接");
  assert.ok(serverRow.children[1].children.some(child => child.className?.includes("vpn-test-help")));
  assert.ok(serverRow.children[1].children.includes(vm.runInContext('vpnProbeState.result',context)));
  assert.equal(vm.runInContext('vpnProbeState.button.disabled',context),true);
  vm.runInContext('vpnModeRow.input.value="only";vpnModeRow.input.listeners.input();vpnServerRow.input.value="quic://draft.example.com:8444/vpn";vpnServerRow.input.listeners.input();revision="r1"',context);
  let request;
  context.api=async(path,options)=>{request={path,body:JSON.parse(options.body)};return {ok:true,stage:"datagram",elapsed_ms:4,detail:"echo verified",address_in_use:true}};
  await vm.runInContext('vpnProbeState.button.listeners.click()',context);
  assert.equal(request.path,"vpn-test");
  assert.equal(request.body.fields["vpn-server"],"quic://draft.example.com:8444/vpn");
  assert.equal(request.body.fields["vpn-mode"],"only");
  assert.equal(vm.runInContext('revision',context),"r1");
  assert.equal(vm.runInContext('vpnServerRow.dirty',context),true);
  assert.match(vm.runInContext('vpnProbeState.result.textContent',context),/4 ms/);
  assert.match(vm.runInContext('vpnProbeState.result.textContent',context),/echo verified/);
  assert.equal(vm.runInContext('vpnProbeState.button.disabled',context),false);
});
test("VPN connection tests suppress stale responses and recover after failures", async () => {
  const {context}=await vpnProbePage();
  vm.runInContext('vpnModeRow.input.value="both";vpnModeRow.input.listeners.input()',context);
  let finish;let calls=0;context.api=()=>{calls++;return new Promise(resolve=>finish=resolve)};
  const pending=vm.runInContext('testVPNConnection()',context);
  await vm.runInContext('testVPNConnection()',context);
  assert.equal(calls,1);
  assert.equal(vm.runInContext('vpnProbeState.button.disabled',context),true);
  vm.runInContext('vpnServerRow.input.value="quic://changed.example.com:8444/vpn";vpnServerRow.input.listeners.input()',context);
  finish({ok:true,stage:"datagram",elapsed_ms:1});await pending;
  assert.equal(vm.runInContext('vpnProbeState.result.hidden',context),true);
  assert.equal(vm.runInContext('vpnProbeState.button.disabled',context),false);
  context.api=async()=>{throw new Error("certificate signed by unknown authority")};
  await vm.runInContext('testVPNConnection()',context);
  assert.match(vm.runInContext('vpnProbeState.result.textContent',context),/unknown authority/);
  assert.equal(vm.runInContext('vpnProbeState.button.disabled',context),false);
  vm.runInContext('renderConfigFields([{key:"vpn-mode",value:"both",group:"独立 VPN"}],{},"server")',context);
  assert.equal(vm.runInContext('vpnProbeState',context),null);
});

test("VPN padding counters are independent of IP traffic and expose old peer support", async () => {
 const {context}=await page();
 context.before={time_ms:1000,tx_bytes:0,rx_bytes:0,health:{vpn:{generation:"g1",stats:{tx_ip_bytes:0,rx_ip_bytes:0,noise_tx_bytes:1000,noise_rx_bytes:2000}}}};
 context.after={time_ms:2000,tx_bytes:0,rx_bytes:0,health:{vpn:{generation:"g1",stats:{tx_ip_bytes:0,rx_ip_bytes:0,noise_tx_bytes:4000,noise_rx_bytes:6000}}}};
 const rates=JSON.parse(vm.runInContext('JSON.stringify(trafficRates(after,before))',context));
 assert.equal(rates.vpnTX,0);assert.equal(rates.vpnNoiseTX,3000);assert.equal(rates.vpnNoiseRX,4000);
 assert.match(vm.runInContext('vpnObservationText({enabled:true,state:"connected",noise_rate:10240,noise_traffic:true,noise_idle:true,stats:{noise_unsupported_connections:1}})',context),/更新两端/);
 vm.runInContext('$("traffic-source").value="vpn"; $("traffic-metric").value="noise"',context);
 assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(chartMetric().keys)',context)),["vpnNoiseTX","vpnNoiseRX"]);
});

test("VPN manual controls reflect client status and serialize requests without saving", async () => {
  const {context,elements}=await page();
  vm.runInContext('renderVPNControls({role:"server",enabled:true,state:"listening"})',context);
  assert.equal(elements.get("vpn-controls").hidden,false);
  vm.runInContext('renderVPNControls({role:"client",enabled:true,state:"stopped"})',context);
  assert.equal(elements.get("vpn-controls").hidden,false);
  assert.equal(elements.get("vpn-start").disabled,false);
  assert.equal(elements.get("vpn-stop").disabled,true);
  let finish; const calls=[];
  context.api=async(path,options)=>{calls.push({path,body:options.body});return new Promise(resolve=>finish=resolve)};
  const pending=vm.runInContext('controlVPN(true)',context);
  assert.equal(elements.get("vpn-start").disabled,true);
  await vm.runInContext('controlVPN(true)',context);
  assert.equal(calls.length,1);
  assert.equal(calls[0].path,"vpn-start");
  assert.equal(calls[0].body,"{}");
  finish({runtime:{vpn:{role:"client",enabled:true,state:"connecting"}}});
  await pending;
  assert.equal(elements.get("vpn-start").disabled,true);
  assert.equal(elements.get("vpn-stop").disabled,false);
  context.api=async(path)=>{calls.push({path});return {runtime:{vpn:{role:"client",enabled:true,state:"stopped"}}}};
  await vm.runInContext('controlVPN(false)',context);
  assert.equal(calls[1].path,"vpn-stop");
  assert.equal(elements.get("vpn-start").disabled,false);
  vm.runInContext('renderVPNControls({role:"client",enabled:false,state:"disabled"})',context);
  assert.equal(elements.get("vpn-start").disabled,true);
  assert.equal(elements.get("vpn-stop").disabled,true);
});

test("VPN client prompts once before cleaning up a previous session", async () => {
  const {context,elements}=await page();
  let prompts=0, confirmed=false;
  const calls=[];
  context.window.confirm=()=>{prompts++; return confirmed;};
  context.api=async path=>{
    calls.push(path);
    return {runtime:{vpn:{role:"client",enabled:true,state:"stopped"}}};
  };
  const render='renderVPNControls({role:"client",enabled:true,state:"stopped",recovery_pending:true})';
  vm.runInContext(render,context);
  vm.runInContext(render,context);
  assert.equal(prompts,1);
  assert.deepEqual(calls,[]);
  assert.equal(elements.get("vpn-start").disabled,true);
  assert.equal(elements.get("vpn-stop").disabled,false);
  assert.equal(elements.get("vpn-recovery-warning").hidden,false);
  await vm.runInContext('controlVPN(true)',context);
  assert.deepEqual(calls,[]);
  confirmed=true;
  await vm.runInContext('controlVPN(false)',context);
  assert.equal(prompts,2);
  assert.deepEqual(calls,["vpn-stop"]);
  assert.equal(elements.get("vpn-recovery-warning").hidden,true);
  assert.equal(elements.get("vpn-start").disabled,false);
});

test("VPN queue observation exposes cumulative metrics and tolerates older servers", async () => {
 const {context}=await page();
 assert.equal(vm.runInContext('vpnQueueObservationText({enabled:true,stats:{}})',context),"");
 const result=vm.runInContext('vpnQueueObservationText({enabled:true,stats:{send_queue_peak_packets:64,send_queue_max_wait_ms:123.45,send_queue_expired_packets:7,send_queue_overflow_packets:8,send_datagram_max_wait_ms:1.2,send_admission_wait_ms:456.7,tun_delivery_max_wait_ms:2.3}})',context);
 for(const text of ["64 / 64","123.5 ms","7 / 8","1.2 ms","456.7 ms","2.3 ms"]) assert.ok(result.includes(text),result);
});

test("VPN observations expose MSS and fragment eviction counters", async () => {
 const {context}=await page();
 const result=vm.runInContext('vpnQueueObservationText({enabled:true,stats:{send_queue_max_wait_ms:0,tcp_mss_clamped_packets:123,fragment_reassembly_expired_packets:45,fragment_reassembly_evicted_packets:67}})',context);
 assert.match(result,/123/);assert.match(result,/45 \/ 67/);
});

test("VPN URL validation accepts secure transport alternatives and preserves proxy rules", async () => {
 const {context}=await page();
 for(const address of ["udp://vpn.example.com:8445/vpn","quic://vpn.example.com:8444/vpn","tcp://vpn.example.com:8444/vpn","wss://vpn.example.com:443/vpn"]){
  context.address=address;
  assert.equal(vm.runInContext('configValueError("vpn-server",address,{type:"vpn-url"})',context),"",address);
 }
 for(const address of ["ws://vpn.example.com:8444/vpn","tcp://vpn.example.com/vpn","wss://vpn.example.com/vpn","wss://user:secret@vpn.example.com:443/vpn","wss://vpn.example.com:443/tunnel","wss://vpn.example.com:443/vpn?token=secret"]){
  context.address=address;
  assert.notEqual(vm.runInContext('configValueError("vpn-server",address,{type:"vpn-url"})',context),"",address);
 }
 assert.notEqual(vm.runInContext('configValueError("server","tcp://vpn.example.com:8444/vpn",{type:"url"})',context),"");
});
test("VPN overview distinguishes reliable transports without QUIC congestion labels", async () => {
 const {context}=await page();
 const text=vm.runInContext('vpnObservationText({enabled:true,state:"connected",transport:"wss",address:"vpn.example.com:8444",stats:{active_connections:1}})',context);
 assert.match(text,/WSS/);
 const metrics=vm.runInContext('vpnQueueObservationText({enabled:true,transport:"tcp",stats:{send_queue_max_wait_ms:5,send_datagram_max_wait_ms:3}})',context);
 assert.doesNotMatch(metrics,/QUIC/);
 assert.match(metrics,/3\.0 ms/);
});

test("VPN fields distinguish live saves from apply-required settings", async () => {
 const {context,elements}=await page();
 context.fields=[
  {key:"vpn-noise-rate",value:"0",group:"独立 VPN",validation:{type:"bytes",live:true}},
  {key:"vpn-mtu",value:"1280",group:"独立 VPN",validation:{type:"integer"}}
 ];
 vm.runInContext('renderConfigFields(fields,{cli_overrides:[]},"server")',context);
 const group=elements.get("config-fields").children[0];
 assert.match(configRow(group,"vpn-noise-rate").children[0].children.at(-1).textContent,/保存后立即生效/);
 assert.match(configRow(group,"vpn-mtu").children[0].children.at(-1).textContent,/应用后生效/);
});

for (const role of ["client", "server"]) test(`${role} VPN rows show scoped restart icons and preserve unsaved drafts`, async () => {
 const {context,elements}=await page();
 context.fields=[
 {key:"vpn-server",value:"tcp://vpn.example.com:8444/vpn",group:"独立 VPN",validation:{type:"vpn-url",live:true}},
 {key:"vpn-mtu",value:"1280",group:"独立 VPN",validation:{type:"integer"}},
 {key:"vpn-key-file",value:"sgate.key",group:"独立 VPN"},
 {key:"vpn-network",value:"10.77.0.0/24",group:"独立 VPN"}];
 vm.runInContext(`revision="saved-version";renderConfigFields(fields,{vpn_restart_supported:true,cli_overrides:["vpn-network"]},${JSON.stringify(role)});
   var mtuEntry=configInputs.find(entry=>entry.key==="vpn-mtu"); mtuEntry.input.value="1200";mtuEntry.dirty=true`,context);
 const group=elements.get("config-fields").children.find(group => group.configSection === "vpn");
 assert.match(configRow(group,"vpn-server").children[0].children.at(-1).textContent,/保存后自动重连/);
 assert.equal(group.children.some(child => child.textContent === "独立 VPN"),false);
 assert.equal(configRow(group,"vpn-server").children.at(-1).type,"button");
 assert.equal(configRow(group,"vpn-network").children.at(-1).type,"button");
 assert.equal(vm.runInContext('vpnRestartButtons.length',context),2);
 const restart = configRow(group,"vpn-mtu").children.at(-1).children[1];
 const otherRestart = configRow(group,"vpn-key-file").children.at(-1).children[1];
 assert.match(restart["aria-label"],/vpn-mtu/);
 assert.equal(restart.className,"secondary config-save");
 assert.match(restart.innerHTML,/<svg/);
 assert.equal(restart.disabled,true);
 assert.match(restart.title,/此配置项没有待生效的修改/);
 let generation = "first";
 const calls=[];context.api=async(path,options)=>{
   calls.push({path,body:JSON.parse(options.body)});
   return {runtime:{vpn:{generation,state:"starting",enabled:true}},vpn_restart_fields:[],requires_restart:true};
 };
 assert.equal(otherRestart.disabled,true);
 await restart.listeners.click({preventDefault(){},stopPropagation(){}});
 assert.deepEqual(calls,[]);
 vm.runInContext('updateVPNRestartPending({vpn_restart_fields:["vpn-mtu","vpn-key-file"]})',context);
 assert.equal(otherRestart.disabled,false);
 vm.runInContext('updateVPNRestartPending({})',context);
 assert.equal(restart.disabled,true);
 assert.equal(otherRestart.disabled,true);
 await otherRestart.listeners.click({preventDefault(){},stopPropagation(){}});
 assert.deepEqual(calls,[]);
 vm.runInContext('updateVPNRestartPending({vpn_restart_fields:["vpn-mtu","vpn-key-file"]})',context);
 assert.equal(otherRestart.disabled,false);
 vm.runInContext('updateVPNRestartPending({vpn_restart_fields:["vpn-mtu"]})',context);
 assert.equal(otherRestart.disabled,true);
 assert.equal(restart.disabled,false);
 assert.match(restart.title,/已保存的 VPN 参数/);
 await otherRestart.listeners.click({preventDefault(){},stopPropagation(){}});
 await restart.listeners.click({preventDefault(){},stopPropagation(){}});
 assert.deepEqual(calls,[{path:"vpn-restart",body:{revision:"saved-version"}}]);
 assert.equal(vm.runInContext('mtuEntry.input.value',context),"1200");
 assert.equal(vm.runInContext('mtuEntry.dirty',context),true);
 assert.equal(restart.disabled,true);
 assert.match(elements.get("notice").textContent,/正在确认/);
 vm.runInContext('observeVPNRestart({generation:"previous",state:"listening"})',context);
 assert.match(elements.get("notice").textContent,/正在确认/);
 vm.runInContext('observeVPNRestart({generation:"first",state:"failed",last_error:"address already in use"})',context);
 assert.match(elements.get("notice").textContent,/VPN 重启失败.*address already in use/);
 assert.equal(restart.disabled,false);
 assert.equal(otherRestart.disabled,true);
 generation = "second";
 await restart.listeners.click({preventDefault(){},stopPropagation(){}});
 context.readyState = role === "client" ? "connected" : "listening";
 vm.runInContext('observeVPNRestart({generation:"second",state:readyState})',context);
 assert.match(elements.get("notice").textContent,role === "client" ? /客户端已连接/ : /服务端已开始监听/);
 assert.equal(restart.disabled,true);
 vm.runInContext('updateVPNRestartPending({vpn_restart_fields:["vpn-mtu","vpn-key-file"]})',context);
 const prompts = [];
 let confirmRestart = false;
 context.window.confirm = message => { prompts.push(message); return confirmRestart; };
 const callCount = calls.length;
 await otherRestart.listeners.click({preventDefault(){},stopPropagation(){}});
 assert.equal(calls.length,callCount);
 assert.equal(restart.disabled,false);
 assert.equal(otherRestart.disabled,false);
 assert.match(prompts[0],/• vpn-mtu\n• vpn-key-file/);
 assert.doesNotMatch(prompts[0],/vpn-network|1200/);
 confirmRestart = true;
 generation = "third";
 await restart.listeners.click({preventDefault(){},stopPropagation(){}});
 assert.equal(prompts[1],prompts[0]);
 assert.equal(calls.length,callCount+1);
 vm.runInContext('observeVPNRestart({generation:"third",state:readyState})',context);
 assert.equal(restart.disabled,true);
 assert.equal(otherRestart.disabled,true);
 assert.match(vm.runInContext('configSaveMessage({live_applied:["vpn-server"],runtime:{vpn:{enabled:true,state:"connecting"}}})',context),/重新连接/);
 assert.match(vm.runInContext('configSaveMessage({live_applied:["vpn-server"],runtime:{vpn:{enabled:true,state:"stopped"}}})',context),/下次启动/);
});


test("VPN overview shows the server-assigned IP and pending allocation", async () => {
 const {context}=await page();
 const pending=vm.runInContext('vpnObservationText({enabled:true,role:"client",state:"connecting",stats:{}})',context);
 assert.match(pending,/等待服务端分配/);
 const assigned=vm.runInContext('vpnObservationText({enabled:true,role:"client",state:"connected",client_ip:"10.77.0.19",stats:{}})',context);
 assert.match(assigned,/IP.*10\.77\.0\.19/);
 assert.doesNotMatch(assigned,/等待服务端分配/);
});


test("VPN server overview shows observed and virtual addresses and clears old sessions", async () => {
 const {context,elements}=await page();
 vm.runInContext('renderVPNClients({enabled:true,role:"server",clients:[{public_ip:"203.0.113.7",vpn_ip:"10.77.0.2",transport:"wss"}]})',context);
 const container=elements.get("vpn-clients");
 assert.equal(container.hidden,false);
 let cells=container.children[1].children[1].children[0].children;
 assert.deepEqual(cells.map(cell=>cell.textContent),["203.0.113.7","10.77.0.2","WSS"]);
 vm.runInContext('renderVPNClients({enabled:true,role:"server",clients:[]})',context);
 assert.equal(container.children.length,2);
 assert.match(container.children[1].textContent,/暂无/);
 vm.runInContext('renderVPNClients({enabled:true,role:"client",clients:[{public_ip:"malicious"}]})',context);
 assert.equal(container.hidden,true);
 assert.equal(container.children.length,0);
});


test("UDP VPN overview reports datagrams without QUIC congestion metrics", async () => {
 const {context}=await page();
 const text=vm.runInContext('vpnQueueObservationText({enabled:true,transport:"udp",stats:{send_queue_max_wait_ms:0,udp_tx_datagrams:12,udp_rx_datagrams:8,udp_receive_queue_drops:2}})',context);
 assert.match(text,/12 \/ 8/);
 assert.match(text,/业务数据无隧道重传/);
 assert.doesNotMatch(text,/QUIC RTT/);
});

test("VPN account page saves dedicated client credentials and probes saved settings", async () => {
  const { context, elements } = await page();
  context.vpnAccounts = {path:"/private/vpn-client-credentials.json",revision:"v1",accounts:[]};
  vm.runInContext('state={authenticated:true,role:"client"}; renderVPNAccounts(vpnAccounts)', context);
  const calls=[];
  context.api = async (path,options) => {
    calls.push([path,JSON.parse(options.body)]);
    if (path === "vpn-test") return {ok:true,stage:"auth",elapsed_ms:10};
    return {...context.vpnAccounts,revision:"v2",accounts:[{username:"alice",disabled:false}]};
  };
  elements.get("vpn-account-password").value = "new-private";
  elements.get("vpn-account-toggle-password").listeners.click();
  assert.equal(elements.get("vpn-account-password").type, "text");
  await vm.runInContext('runVPNAccountAction("save",{action:"save",username:"alice",password:"new-private"})', context);
  assert.deepEqual(calls[0],["vpn-accounts",{action:"save",username:"alice",password:"new-private",revision:"v1"}]);
  assert.equal(elements.get("vpn-account-name").value,"alice");
  assert.equal(elements.get("vpn-account-password").value,"");
  assert.equal(elements.get("vpn-account-password").type, "password");
  assert.equal(elements.get("vpn-account-test-panel").hidden,false);
  await vm.runInContext('runVPNAccountAction("test")', context);
  assert.deepEqual(calls[1],["vpn-test",{fields:{}}]);
  assert.match(elements.get("vpn-account-test-result").textContent,/VPN 测试成功/);
});

test("client VPN wizard tests and applies its own settings after saving optional credentials", async () => {
  const { context, elements } = await page();
  context.wizardFields = [
    {key:"vpn-mode", value:"disabled", validation:{choices:["disabled","both","only"]}},
    {key:"vpn-server", value:"", validation:{type:"vpn-url"}},
    {key:"vpn-key-file", value:"existing.key"},
    {key:"vpn-credentials-file", value:""},
    {key:"heartbeat", value:"20s"},
  ];
  vm.runInContext(`
    state = {authenticated:true, role:"client"};
    revision = "config-v1";
    renderConfigFields(wizardFields, {cli_overrides:["vpn-key-file"]}, "client");
    const heartbeat = configInputs.find(entry => entry.key === "heartbeat");
    heartbeat.input.value = "30s";
    heartbeat.input.listeners.input();
    openVPNWizard();
  `, context);
  assert.equal(elements.get("vpn-wizard-nav").hidden, false);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-key-file").input.disabled', context), true);
  context.document.getElementById("vpn-wizard").querySelectorAll = () =>
    Array.from(elements, ([id, node]) => id.startsWith("vpn-wizard-") ? node : null).filter(Boolean);
  const calls = [];
  const account = {path:"credentials.json", revision:"account-v1", accounts:[]};
  context.api = async (path, options) => {
    calls.push([path, options ? JSON.parse(options.body) : null]);
    if (path === "vpn-profiles") return {items:[]};
    if (!options) return account;
    if (path === "vpn-accounts") return {
      ...account, accounts:[{username:"alice"}], config_changed:true, config_value:account.path,
      previous_config_revision:"config-v1", config_revision:"config-v2",
    };
    if (path === "vpn-test") return {ok:true, stage:"datagram", elapsed_ms:10};
    return {revision:"config-v3", requires_restart:false, applied:true};
  };
  const next = elements.get("vpn-wizard-next").listeners.click;
  await next();
  assert.equal(calls.length, 0);
  vm.runInContext(`
    vpnWizard.fields.get("vpn-mode").input.value = "only";
    vpnWizard.fields.get("vpn-server").input.value = "quic://vpn.example.com:8444/vpn";
  `, context);
  await next();
  elements.get("vpn-wizard-user").value = "alice";
  elements.get("vpn-wizard-password").value = "private";
  const togglePassword = elements.get("vpn-wizard-toggle-password").listeners.click;
  togglePassword();
  assert.equal(elements.get("vpn-wizard-password").type, "text");
  await next();
  assert.equal(elements.get("vpn-wizard-finish").hidden, true);
  await vm.runInContext('runVPNWizard("credentials")', context);
  assert.equal(elements.get("vpn-wizard-password").value, "");
  assert.equal(elements.get("vpn-wizard-password").type, "password");
  await next();
  await elements.get("vpn-wizard-skip").listeners.click();
  assert.equal(elements.get("vpn-wizard-finish").hidden, false);
  await elements.get("vpn-wizard-test").listeners.click();
  await elements.get("vpn-wizard-apply").listeners.click();
  const fields = {"vpn-mode":"only", "vpn-server":"quic://vpn.example.com:8444/vpn"};
  assert.deepEqual(calls, [
    ["vpn-profiles", null],
    ["vpn-accounts", null],
    ["vpn-accounts", {action:"save", username:"alice", password:"private", revision:"account-v1"}],
    ["vpn-profiles", null],
    ["vpn-test", {fields}],
    ["config", {fields, revision:"config-v2", apply:true}],
  ]);
  assert.equal(elements.get("vpn-wizard-overview").hidden, false);
  assert.equal(vm.runInContext("JSON.stringify(configEdits())", context), '{"heartbeat":"30s"}');
  vm.runInContext('updateNavigationRole("server")', context);
  assert.equal(elements.get("vpn-wizard-nav").hidden, false);
});

test("server VPN wizard validates listeners, creates accounts, and reports listening or startup failures", async () => {
  const { context, elements } = await page();
  context.wizardFields = [
    {key:"vpn-mode", value:"only", validation:{choices:["disabled","both","only"]}},
    {key:"vpn-quic-listen", value:"", validation:{type:"listen"}},
    {key:"vpn-udp-listen", value:"", validation:{type:"listen"}},
    {key:"vpn-tcp-listen", value:"", validation:{type:"listen"}},
    {key:"vpn-tls-cert", value:"tls.pem"},
    {key:"vpn-accounts-file", value:""},
  ];
  context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
  vm.runInContext(`
    state = {authenticated:true, role:"server"};
    revision = "v1";
    renderConfigFields(wizardFields, {}, "server");
  `, context);
  const calls = [];
  const account = {path:"vpn-server-accounts.json", revision:"a1", accounts:[]};
  context.api = async (path, options) => {
    calls.push([path, options ? JSON.parse(options.body) : null]);
    if (path === "vpn-server-files") return options ? {path:"/srv/tls.pem", revision:"f2"} : {
      "vpn-tls-cert":{path:"/srv/tls.pem", revision:"f1"},
    };
    if (!options) return account;
    if (path === "vpn-accounts" && calls.at(-1)[1].action === "delete") return {...account, revision:"a3"};
    if (path === "vpn-accounts") return {
      ...account, revision:"a2", accounts:[{username:"alice"}], config_changed:true, config_value:account.path,
      previous_config_revision:"v1", config_revision:"v2",
    };
    return {revision:"v3", applied:true, requires_restart:false,
      runtime:{vpn:{role:"server", enabled:true, state:"listening", udp_address:"0.0.0.0:8445"}}};
  };
  await vm.runInContext("openVPNWizard()", context);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-udp-listen").input.value', context), "0.0.0.0:8445");
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tcp-listen").input.value', context), "0.0.0.0:8444");
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tls-cert").input.value', context), "/srv/tls.pem");
  await vm.runInContext('runVPNWizard("server-file", {key:"vpn-tls-cert", selected:{size:10,text:async () => "certificate"}})', context);
  vm.runInContext(`
    vpnWizard.fields.get("vpn-udp-listen").input.value = "";
    vpnWizard.fields.get("vpn-tcp-listen").input.value = "";
  `, context);
  const next = elements.get("vpn-wizard-next").listeners.click;
  await next();
  assert.equal(calls.length, 2);
  assert.match(elements.get("vpn-wizard-result").textContent, /至少配置一个/);
  vm.runInContext('vpnWizard.fields.get("vpn-udp-listen").input.value = "0.0.0.0:8445"', context);
  await next();
  assert.equal(elements.get("vpn-wizard-account-save").textContent, "新增 VPN 账号");
  elements.get("vpn-wizard-user").value = "alice";
  elements.get("vpn-wizard-password").value = "secret";
  await vm.runInContext('runVPNWizard("credentials")', context);
  const accounts = elements.get("vpn-wizard-account-list");
  assert.equal(accounts.hidden, false);
  assert.deepEqual(accounts.children.map(item => item.children[0].textContent), ["alice"]);
  assert.equal(elements.get("vpn-wizard-password").value, "");
  const remove = accounts.children[0].children[1].listeners.click;
  context.window.confirm = () => false;
  await remove();
  assert.equal(accounts.hidden, false);
  elements.get("vpn-wizard-user").value = "unsaved";
  context.window.confirm = () => true;
  await remove();
  assert.equal(accounts.hidden, true);
  assert.equal(accounts.children.length, 0);
  assert.equal(elements.get("vpn-wizard-user").value, "unsaved");
  elements.get("vpn-wizard-user").value = "";
  await next(); // Optional mesh step.
  await elements.get("vpn-wizard-skip").listeners.click();
  await elements.get("vpn-wizard-skip").listeners.click();
  assert.equal(vm.runInContext("vpnWizard.step", context), 4);
  assert.equal(elements.get("vpn-wizard-test").hidden, true);
  assert.equal(elements.get("vpn-wizard-apply-start").hidden, true);
  vm.runInContext('renderRuntime = runtime => renderVPNControls(runtime.vpn)', context);
  await elements.get("vpn-wizard-apply").listeners.click();
  assert.deepEqual(calls, [
    ["vpn-server-files", null],
    ["vpn-server-files", {field:"vpn-tls-cert", revision:"f1", content:"certificate"}],
    ["vpn-server-validate", {fields:{"vpn-udp-listen":"0.0.0.0:8445"},revision:"v1",parameters:true}],
    ["vpn-accounts", null],
    ["vpn-accounts", {action:"create", username:"alice", password:"secret", revision:"a1"}],
    ["vpn-accounts", {action:"delete", username:"alice", password:"", revision:"a2"}],
    ["vpn-server-validate", {fields:{"vpn-udp-listen":"0.0.0.0:8445"},revision:"v2",parameters:false}],
    ["config", {revision:"v2", apply:true, fields:{"vpn-udp-listen":"0.0.0.0:8445"}}],
  ]);
  assert.match(elements.get("vpn-wizard-connection").textContent, /监听中.*UDP 0.0.0.0:8445/);
  vm.runInContext('renderVPNControls({role:"server", enabled:true, state:"failed", last_error:"address already in use"})', context);
  assert.match(elements.get("vpn-wizard-connection").textContent, /启动失败.*address already in use/);
});

test("server VPN wizard replaces its configured shared key through manual entry and file import", async () => {
  const { context, elements } = await page();
  context.wizardFields = [{key:"vpn-key-file", value:"shared.key"}];
  context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
  const calls = [];
  context.api = async (path, options) => {
    calls.push([path, options ? JSON.parse(options.body) : null]);
    assert.equal(path, "vpn-server-files");
    if (!options) return {"vpn-key-file":{path:"/srv/shared.key", revision:"k1"}};
    return {path:"/srv/shared.key", revision:calls.length === 2 ? "k2" : "k3"};
  };
  await vm.runInContext('state = {authenticated:true, role:"server"}; renderConfigFields(wizardFields, {}, "server"); openVPNWizard();', context);
  const key = vm.runInContext('vpnWizard.imports.get("key")', context);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-key-file").input.hidden', context), true);
  assert.equal(key.method.value, "manual");
  assert.equal(key.file.hidden, true);
  assert.equal(key.secret.hidden, false);
  key.secret.value = "ab".repeat(32);
  await vm.runInContext('runVPNWizard("key")', context);
  assert.equal(key.secret.value, "");
  key.method.value = "file";
  key.method.listeners.change();
  assert.equal(key.secret.hidden, true);
  assert.equal(key.file.hidden, false);
  key.file.files = [{size:65, text:async () => "CD".repeat(32) + "\n"}];
  await vm.runInContext('runVPNWizard("key")', context);
  assert.deepEqual(calls, [
    ["vpn-server-files", null],
    ["vpn-server-files", {field:"vpn-key-file", revision:"k1", content:"ab".repeat(32)}],
    ["vpn-server-files", {field:"vpn-key-file", revision:"k2", content:"CD".repeat(32)}],
  ]);
  assert.match(elements.get("vpn-wizard-result").textContent, /已覆盖/);
});

test("VPN wizard imports pasted and uploaded keys and adapts CA guidance to UDP", async () => {
  const { context, elements } = await page();
  context.wizardFields = [
    {key:"vpn-server", value:"quic://vpn.example.com:8444/vpn"},
    {key:"vpn-key-file", value:""},
    {key:"vpn-tls-ca", value:""},
  ];
  context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
  vm.runInContext(`
    state = {authenticated:true, role:"client"};
    renderConfigFields(wizardFields, {}, "client");
    openVPNWizard();
  `, context);
  const imports = vm.runInContext("vpnWizard.imports", context);
  const key = imports.get("key");
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-key-file").input.type', context), "hidden");
  const keyHeading = elements.get("vpn-wizard-server-fields").children[1].children[0];
  assert.ok(keyHeading.children.includes(key.method));
  assert.ok(!key.panel.children.includes(key.method));
  const calls = [];
  context.api = async (path, options) => {
    calls.push([path, JSON.parse(options.body)]);
    return {path:"/client/vpn-client-import.key"};
  };
  key.file.files = [];
  key.secret.value = "ab".repeat(32);
  await vm.runInContext('runVPNWizard("key")', context);
  assert.equal(key.secret.value, "");
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-key-file").input.value', context), "/client/vpn-client-import.key");
  key.method.value = "file";
  key.method.listeners.change();
  assert.equal(key.secret.hidden, true);
  assert.equal(key.file.hidden, false);
  key.file.files = [{size:65, text:async () => "CD".repeat(32) + "\n"}];
  await vm.runInContext('runVPNWizard("key")', context);
  assert.deepEqual(calls, [
    ["vpn-client-file", {kind:"key", content:"ab".repeat(32)}],
    ["vpn-client-file", {kind:"key", content:"CD".repeat(32)}],
  ]);
  vm.runInContext(`
    const address = vpnWizard.fields.get("vpn-server").input;
    address.value = "udp://vpn.example.com:8445/vpn";
    address.listeners.input();
  `, context);
  assert.equal(imports.get("ca").panel.hidden, false);
  assert.match(vm.runInContext('vpnWizard.fields.get("vpn-tls-ca").help.textContent',context), /无需 CA/);
});

test("UDP P2P wizard keeps verified-control CA import available", async () => {
  const { context } = await page();
  context.wizardFields = [
    {key:"vpn-server",value:"udp://vpn.example.com:8445/vpn"},
    {key:"vpn-peer-mode",value:"relay",validation:{type:"enum",choices:["relay","auto"]}},
    {key:"vpn-peer-interface",value:"Ethernet"},
    {key:"vpn-tls-skip-verify",value:"true",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-tls-ca",value:"/client/p2p-ca.pem"},
  ];
  context.document.getElementById("vpn-wizard").querySelectorAll=()=>[];
  vm.runInContext(`
    state={authenticated:true,role:"client"};renderConfigFields(wizardFields,{},"client");openVPNWizard();
    const mode=vpnWizard.fields.get("vpn-peer-mode").input;
    const ca=vpnWizard.fields.get("vpn-tls-ca");
  `,context);
  assert.equal(vm.runInContext('vpnWizard.imports.get("ca").panel.hidden',context),false);
  vm.runInContext('mode.value="auto";mode.listeners.input()',context);
  assert.equal(vm.runInContext('vpnWizard.imports.get("ca").panel.hidden',context),false);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-peer-interface").row.hidden',context),false);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tls-skip-verify").row.hidden',context),true);
  assert.match(vm.runInContext('ca.row.children[2].textContent',context),/默认校验/);
  assert.equal(vm.runInContext('ca.input.value',context),"/client/p2p-ca.pem");
  vm.runInContext('mode.value="relay";mode.listeners.input()',context);
  assert.equal(vm.runInContext('vpnWizard.imports.get("ca").panel.hidden',context),false);
  assert.equal(vm.runInContext('ca.input.value',context),"/client/p2p-ca.pem");
});

test("VPN wizard applies before starting or restarting and displays connection failures", async () => {
  for (const running of [false, true]) {
    const { context, elements } = await page();
    context.wizardFields = [
      {key:"vpn-mode", value:"only", validation:{choices:["disabled","both","only"]}},
      {key:"vpn-server", value:"tcp://vpn.example.com:8444/vpn"},
      {key:"vpn-tls-skip-verify", value:"false", validation:{type:"boolean", choices:["true","false"]}},
      {key:"vpn-tls-ca", value:""},
    ];
    context.running = running;
    context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
    vm.runInContext(`
      state = {authenticated:true, role:"client"};
      revision = "v1";
      renderConfigFields(wizardFields, {}, "client");
      renderVPNControls({role:"client", enabled:true, state:running ? "connected" : "stopped"});
      openVPNWizard();
      showVPNWizardStep(3);
      const skip = vpnWizard.fields.get("vpn-tls-skip-verify").input;
      const ca = vpnWizard.fields.get("vpn-tls-ca");
      ca.input.value = "/client/custom-ca.pem";
      skip.checked = true;
      skip.listeners.input();
    `, context);
    assert.equal(vm.runInContext('vpnWizard.imports.get("ca").panel.hidden', context), true);
    assert.equal(vm.runInContext("ca.row.hidden", context), true);
    vm.runInContext("skip.checked = false; skip.listeners.input();", context);
    assert.equal(vm.runInContext("ca.row.hidden", context), false);
    assert.equal(vm.runInContext("ca.input.value", context), "/client/custom-ca.pem");
    vm.runInContext('ca.input.value = ""; skip.checked = true; skip.listeners.input();', context);
    assert.match(elements.get("vpn-wizard-apply-start").textContent, running ? /重启 VPN/ : /启动 VPN/);
    const calls = [];
    context.api = async (path, options) => {
      calls.push(path);
      if (path === "config") {
        assert.deepEqual(JSON.parse(options.body), {revision:"v1", apply:true, fields:{"vpn-tls-skip-verify":"true"}});
        return {revision:"v2", applied:true, requires_restart:false};
      }
      return {};
    };
    await elements.get("vpn-wizard-apply-start").listeners.click();
    assert.deepEqual(calls, running ? ["config","vpn-stop","vpn-start"] : ["config","vpn-start"]);
    const status = elements.get("vpn-wizard-connection");
    assert.equal(status.hidden, false);
    assert.match(status.textContent, /启动中/);
    vm.runInContext('renderVPNControls({role:"client", enabled:true, state:"reconnecting", last_error:"authentication rejected"})', context);
    assert.match(status.textContent, /重连中.*authentication rejected/);
    vm.runInContext('renderVPNControls({role:"client", enabled:true, state:"connected"})', context);
    assert.match(status.textContent, /已连接/);
    assert.doesNotMatch(status.textContent, /authentication rejected/);
  }
});

test("server VPN account rows expose rename, disable and delete without revealing passwords", async () => {
  const { context, elements } = await page();
  context.vpnAccounts = {path:"/private/vpn-server-accounts.json",revision:"v1",accounts:[{username:"alice",disabled:false}]};
  vm.runInContext('state={authenticated:true,role:"server"}; renderVPNAccounts(vpnAccounts)', context);
  elements.get("vpn-account-list").children[0].children[3].children[0].listeners.click();
  const row = elements.get("vpn-account-list").children[0];
  const [password, toggle] = row.children[1].children[1].children;
  assert.equal(password.value,"");
  assert.equal(password.type,"password");
  assert.equal(toggle.type,"button");
  password.value = "edited";
  toggle.listeners.click();
  assert.equal(password.type,"text");
  assert.equal(password.value,"edited");
  toggle.listeners.click();
  assert.equal(password.type,"password");
  password.value = "";
  assert.equal(elements.get("vpn-account-test-panel").hidden,true);
  row.children[0].children[1].value = "bob";
  row.children[2].children[1].checked = true;
  const calls = [];
  context.api = async (path,options) => {
    assert.equal(path,"vpn-accounts");
    calls.push(JSON.parse(options.body));
    return {...context.vpnAccounts,revision:"v2",accounts:calls.length === 1 ? [{username:"bob",disabled:true}] : []};
  };
  row.listeners.submit({preventDefault(){}});
  await new Promise(setImmediate);
  assert.deepEqual(calls[0],{action:"update",username:"alice",new_username:"bob",password:"",disabled:true,no_relay:false,revision:"v1"});
  context.window.confirm = () => true;
  elements.get("vpn-account-list").children[0].children[3].children[0].listeners.click();
  elements.get("vpn-account-list").children[0].children[4].children[2].listeners.click();
  await new Promise(setImmediate);
  assert.deepEqual(calls[1],{action:"delete",username:"bob",revision:"v2"});
  assert.equal(elements.get("vpn-account-list").children.length,0);
});

test("client settings use feature navigation and retain drafts across sections", async () => {
  const { context, elements } = await page();
  const panel = Object.assign(context.document.getElementById("configuration"), {id:"configuration", hidden:true});
  const entries = ["mappings","connection","performance","noise","vpn","management","framework"];
  const proxyNav = context.document.getElementById("proxy-nav");
  const vpnNav = context.document.getElementById("vpn-nav");
  const nav = entries.map(configSection => ({
    dataset:{tab:"configuration",configSection},
    classList:{toggle(_,selected){this.selected=selected;}},
    closest(selector) {
      const group = configSection === "vpn" ? vpnNav : entries.indexOf(configSection) < 4 ? proxyNav : null;
      if (selector === ".nav-group") return group;
      return this.hidden || group?.hidden ? this : null;
    },
  }));
  const original = context.document.querySelectorAll;
  context.document.querySelectorAll = selector => {
    if (selector === "[data-config-section]") return nav;
    if (selector === "[data-tab]") return nav;
    if (selector === ".tab") return [panel];
    return original(selector);
  };
  context.featureFields = [
    {key:"proxies",kind:"proxies",mappings:[],group:"代理与通道"},
    {key:"tls-ca",value:"ca.pem",group:"代理与通道"},
    {key:"buffer-bytes",value:"4194304",group:"代理与通道",validation:{type:"integer",min:"0"}},
    {key:"noise-interval",value:"0s",group:"代理与通道"},
    {key:"vpn-mode",value:"disabled",group:"独立 VPN",validation:{choices:["disabled","only","both"]}},
    {key:"vpn-server",value:"",group:"独立 VPN",validation:{live:true}},
    {key:"admin_enabled",value:"true",group:"Web 管理"},
    {key:"master_type",value:"sock",group:"服务框架"},
  ];
  vm.runInContext('renderConfigFields(featureFields, {vpn_restart_supported:true}, "client"); showAdminTab("configuration","connection")', context);
  const shown = () => elements.get("config-fields").children.filter(group => !group.hidden).map(group => group.configSection);
  assert.deepEqual(shown(),["mappings","connection"]);
  assert.equal(elements.get("tunnel-accounts-nav").hidden,true);
  assert.equal(proxyNav.hidden,false);
  assert.equal(proxyNav.open,true);
  assert.equal(vpnNav.hidden,false);
  assert.ok(nav.every(button => !button.hidden));
  const entry = key => vm.runInContext('configInputs.find(e => e.key === ' + JSON.stringify(key) + ')', context);
  const mappings = entry("proxies");
  mappings.controls[0].listeners.click();
  const draftMapping = mappings.rows[0];
  draftMapping.listen.value = "127.0.0.1:9001";
  draftMapping.server.value = "ws://localhost:8080/tunnel";
  draftMapping.listen.listeners.input();
  vm.runInContext('showAdminTab("configuration","mappings")', context);
  assert.deepEqual(shown(),["mappings"]);
  assert.equal(entry("proxies").rows[0],draftMapping);
  assert.equal(entry("proxies").rows[0].listen.value,"127.0.0.1:9001");
  vm.runInContext('showAdminTab("configuration","connection")', context);
  assert.deepEqual(shown(),["mappings","connection"]);
  const server = entry("tls-ca").input;
  server.value = "ws://localhost:9000/tunnel";
  server.listeners.input();
  vm.runInContext('showAdminTab("configuration","vpn")', context);
  assert.deepEqual(shown(),["vpn"]);
  assert.equal(elements.get("config-heading").textContent,"VPN 配置");
  assert.equal(nav.find(button=>button.dataset.configSection==="vpn").classList.selected,true);
  assert.equal(vpnNav.open,true);
  assert.equal(vm.runInContext('vpnRestartButtons.length',context),1);
  assert.ok(elements.get("vpn-test-button") || vm.runInContext('vpnProbeState.button',context));
  vm.runInContext('showAdminTab("configuration","connection")', context);
  assert.equal(entry("tls-ca").input,server);
  assert.equal(vm.runInContext('configEdits()["tls-ca"]', context),"ws://localhost:9000/tunnel");

  const buffer = entry("buffer-bytes").input;
  buffer.value = "bad";
  assert.equal(vm.runInContext('validateConfigForm()',context),false);
  assert.deepEqual(shown(),["performance"]);
  assert.equal(buffer.focused,true);
  vm.runInContext('showConfigSaveError({message:"invalid VPN",fieldErrors:{"vpn-mode":"invalid VPN"}})',context);
  assert.deepEqual(shown(),["vpn"]);

  vm.runInContext(`renderConfigFields([
    ...featureFields.filter(field=>!["proxies","server","vpn-server"].includes(field.key)),
    {key:"target",value:"127.0.0.1:8080",group:"代理与通道"},
    {key:"session-ttl",value:"2m",group:"代理与通道"}
  ], {vpn_restart_supported:true}, "server"); showAdminTab("configuration","connection")`,context);
  assert.equal(elements.get("tunnel-accounts-nav").hidden,false);
  assert.equal(proxyNav.hidden,false);
  assert.equal(vpnNav.hidden,false);
  assert.equal(nav.find(button=>button.dataset.configSection==="mappings").hidden,true);
  assert.deepEqual(shown(),["connection"]);
  assert.equal(entry("session-ttl").section,"performance");
  entry("target").input.value = "127.0.0.1:9090";
  entry("target").input.listeners.input();
  vm.runInContext('showAdminTab("configuration","vpn")',context);
  assert.deepEqual(shown(),["vpn"]);
  assert.equal(vm.runInContext('vpnRestartButtons.length',context),1);
  assert.equal(vm.runInContext('configEdits().target',context),"127.0.0.1:9090");
  assert.equal(vm.runInContext('vpnProbeState',context),null);
});

test("proxy mapping controls follow the VPN mode draft, applied mode and CLI override", async () => {
  const { context, elements } = await page();
  context.modeFields = [
    {key:"vpn-mode",value:"both",group:"独立 VPN"},
    {key:"proxies-file",value:"mappings.json",group:"代理与通道"},
    {key:"proxies",kind:"proxies",group:"代理与通道",validation:{live:true},mappings:[
      {listen:"127.0.0.1:2900",server:"quic://example.com:1080/tunnel"}
    ]},
  ];
  vm.runInContext('renderConfigFields(modeFields, {vpn_mode:"both"}, "client")',context);
  const field = key => vm.runInContext('configInputs.find(e=>e.key===' + JSON.stringify(key) + ')',context);
  const editor = field("proxies");
  const row = editor.rows[0];
  row.listen.value = "127.0.0.1:9001";
  row.listen.listeners.input();
  const choose = mode => {
    field("vpn-mode").input.value = mode;
    field("vpn-mode").input.listeners.input();
  };
  choose("only");
  assert.ok(editor.controls.every(control => control.disabled));
  assert.equal(editor.saveButton.disabled,true);
  assert.equal(field("proxies-file").input.disabled,true);
  const help = elements.get("config-fields").children.find(group => group.configSection === "mappings").children[1].children[1];
  assert.match(help.textContent,/已选择仅 VPN/);
  await vm.runInContext("saveConfig(true)",context);
  assert.match(elements.get("notice").textContent,/未保存/);

  choose("both");
  assert.equal(editor.readOnly,false);
  assert.equal(editor.saveButton.disabled,false);
  assert.equal(row.listen.value,"127.0.0.1:9001");
  vm.runInContext('modeFields[0].value="only"; renderConfigFields(modeFields, {vpn_mode:"only"}, "client")',context);
  choose("both");
  assert.equal(field("proxies").readOnly,true);
  vm.runInContext('configInputs.find(e=>e.key==="vpn-mode").original="both"; appliedVPNMode="both"; updateProxyMappingMode()',context);
  assert.equal(field("proxies").readOnly,false);

  vm.runInContext('renderConfigFields(modeFields, {vpn_mode:"only",cli_overrides:["vpn-mode"]}, "client")',context);
  choose("both");
  assert.equal(field("proxies").readOnly,true);
});

test("server VPN chart filters virtual IPs with public addresses and gaps on reconnect", async () => {
  const { context, elements } = await page();
  context.drawChart = () => {};
  context.before = {time_ms:1000, health:{vpn:{role:"server",generation:"vpn1",clients:[
    {vpn_ip:"10.77.0.2",public_ip:"203.0.113.1",generation:"a",stats:{tx_ip_bytes:100,rx_ip_bytes:200,noise_tx_bytes:10,noise_rx_bytes:20}},
    {vpn_ip:"10.77.0.3",public_ip:"203.0.113.1",generation:"b",stats:{tx_ip_bytes:500,rx_ip_bytes:600,noise_tx_bytes:50,noise_rx_bytes:60}},
  ]}}};
  context.after = JSON.parse(JSON.stringify(context.before));
  context.after.time_ms = 2000;
  for (const client of context.after.health.vpn.clients) {
    client.stats.tx_ip_bytes += 100;
    client.stats.rx_ip_bytes += 200;
    client.stats.noise_tx_bytes += 10;
    client.stats.noise_rx_bytes += 20;
  }
  vm.runInContext('previous=after; $("traffic-source").value="vpn"; points=[{time_ms:2000,vpnTotalTX:999,byVPNIP:vpnClientTrafficRates(after,before)}]; renderTrafficPeers(after)',context);
  const select=elements.get("traffic-vpn-ip");
  assert.equal(select.hidden,false);
  assert.equal(select.children.length,3);
  assert.equal(select.children[1].textContent,"10.77.0.2 (203.0.113.1)");
  assert.equal(select.children[2].textContent,"10.77.0.3 (203.0.113.1)");
  select.value="10.77.0.2";
  select.listeners.change();
  assert.ok(elements.get("traffic-ip-summary").textContent.includes("10.77.0.2 (203.0.113.1)"));
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),110);
  assert.equal(vm.runInContext("chartSamples()[0].vpnTX",context),100);
  assert.equal(vm.runInContext("chartSamples()[0].vpnNoiseRX",context),20);
  context.after.health.vpn.clients[0].generation="reconnected";
  vm.runInContext("points[0].byVPNIP=vpnClientTrafficRates(after,before)",context);
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),undefined);
  select.value="10.77.0.3";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),110);
  select.value="";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),999);
  context.after.health.vpn.role="client";
  vm.runInContext("renderTrafficPeers(after)",context);
  assert.equal(select.hidden,true);
});

test("VPN protocol filters combine with IP and preserve reconnect gaps for each payload metric", async () => {
  const { context, elements } = await page();
  context.drawChart = () => {};
  const clients = ["tcp", "wss", "udp", "quic", "quic"].map((transport, i) => ({
    vpn_ip: "10.77.0." + (i + 2), public_ip: "203.0.113.1", transport, generation: "session" + i,
    stats: {tx_ip_bytes: 0, rx_ip_bytes: 0, noise_tx_bytes: 0, noise_rx_bytes: 0},
  }));
  context.before = {time_ms:1000,health:{vpn:{role:"server",generation:"vpn",clients}}};
  context.after = JSON.parse(JSON.stringify(context.before));
  context.after.time_ms = 2000;
  context.after.health.vpn.clients.forEach((client, i) => {
    client.stats = {tx_ip_bytes:100*(i+1),rx_ip_bytes:200*(i+1),noise_tx_bytes:10*(i+1),noise_rx_bytes:20*(i+1)};
  });
  vm.runInContext('previous=after; $("traffic-source").value="vpn"; points=[{time_ms:2000,vpnRole:"server",byVPNIP:vpnClientTrafficRates(after,before)}]; renderTrafficPeers(after)',context);
  assert.equal(elements.get("traffic-vpn-transport").hidden,false);
  for (const [transport, total] of [["tcp",110],["wss",220],["udp",330],["quic",990]]) {
    elements.get("traffic-vpn-transport").value=transport;
    assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),total);
  }
  elements.get("traffic-vpn-ip").value="10.77.0.5";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTX",context),400);
  assert.equal(vm.runInContext("chartSamples()[0].vpnNoiseRX",context),80);
  elements.get("traffic-vpn-transport").value="tcp";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),0);
  elements.get("traffic-vpn-transport").value="quic";
  context.after.health.vpn.clients[3].generation="new";
  vm.runInContext("points[0].byVPNIP=vpnClientTrafficRates(after,before)",context);
  assert.equal(vm.runInContext("chartSamples()[0].vpnTX",context),null);
  elements.get("traffic-vpn-ip").value="";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),null);
  vm.runInContext('previous={health:{vpn:{role:"client"}}}; renderTrafficScope(); points=[{time_ms:2000,vpnRole:"client",vpnTransport:"wss",vpnTX:100,vpnRX:200,vpnNoiseTX:10,vpnNoiseRX:20,vpnTotalTX:110,vpnTotalRX:220}]',context);
  elements.get("traffic-vpn-transport").value="wss";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),110);
  elements.get("traffic-vpn-transport").value="udp";
  assert.equal(vm.runInContext("chartSamples()[0].vpnTotalTX",context),0);
  elements.get("traffic-source").value="proxy";
  vm.runInContext("renderTrafficScope()",context);
  assert.equal(elements.get("traffic-vpn-transport").hidden,true);
});

test("bandwidth axis labels fit inside the canvas at narrow widths and high pixel ratios", async () => {
  const { context, elements } = await page();
  const canvas = elements.get("traffic-chart");
  const labels = [];
  const drawing = {
    measureText(value) { return { width: value.length * 6.5 }; },
    scale() {}, setLineDash() {}, beginPath() {}, moveTo() {}, lineTo() {}, stroke() {},
    closePath() {}, fill() {}, arc() {},
    createLinearGradient() { return { addColorStop() {} }; },
    fillText(value, x) {
      if (value.endsWith("/s")) labels.push({ value, x, align: this.textAlign });
    },
  };
  canvas.getContext = () => drawing;
  canvas.clientHeight = 220;
  for (const width of [240, 900]) {
    canvas.clientWidth = width;
    for (const ratio of [1, 2]) {
      context.window.devicePixelRatio = ratio;
      for (const rate of [800, 800 * 1024, 800 * 1024 * 1024]) {
        labels.length = 0;
        context.rateSample = rate;
        vm.runInContext('points=[{time_ms:60000,tx:rateSample,rx:0}];drawChart()', context);
        assert.equal(labels.length, 5);
        for (const label of labels) {
          assert.equal(label.align, "right");
          assert.ok(label.x - drawing.measureText(label.value).width >= 8, label.value + " clipped");
        }
        assert.equal(canvas.width, width * ratio);
      }
    }
  }
});


test("server VPN wizard enables initial certificate and private key uploads and saves imported paths", async () => {
  const {context, elements} = await page();
  context.wizardFields = [
    {key:"vpn-mode", value:"only", validation:{choices:["disabled","both","only"]}},
    {key:"vpn-quic-listen", value:""},
    {key:"vpn-udp-listen", value:"0.0.0.0:8445"},
    {key:"vpn-tls-cert", value:""},
    {key:"vpn-tls-key", value:"/srv/missing.pem"},
  ];
  context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
  vm.runInContext(`
    state = {authenticated:true, role:"server"};
    revision = "v1";
    renderConfigFields(wizardFields, {}, "server");
  `, context);
  const calls = [];
  context.api = async (path, options) => {
    if (!options) return {"vpn-tls-cert":{path:""}, "vpn-tls-key":{path:""}};
    const body = JSON.parse(options.body);
    calls.push(body);
    return {path:"/srv/"+body.field+"-new.pem", revision:"new"};
  };
  await vm.runInContext("openVPNWizard()", context);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tls-key").input.value', context), "");
  assert.equal(vm.runInContext('vpnWizardEdits()["vpn-tls-key"]', context), undefined);
  for (const key of ["vpn-tls-cert", "vpn-tls-key"]) {
    context.fieldKey = key;
    assert.equal(vm.runInContext("vpnWizard.fields.get(fieldKey).upload.disabled", context), false);
    await vm.runInContext(`
      var fileControl = vpnWizard.fields.get(fieldKey).row.children[1].children[2];
      fileControl.files = [{size:10,text:async () => "pem"}];
      fileControl.listeners.change();
    `, context);
    assert.match(elements.get("vpn-wizard-result").textContent, /上传完成/);
    assert.equal(vm.runInContext("vpnWizardEdits()[fieldKey]", context), "/srv/"+key+"-new.pem");
  }
  assert.deepEqual(calls, [
    {field:"vpn-tls-cert",revision:"",content:"pem",create:true},
    {field:"vpn-tls-key",revision:"",content:"pem",create:true},
  ]);
});

test("server VPN wizard marks every invalid field, clears edited errors, and returns to backend error fields", async () => {
  const {context, elements} = await page();
  context.wizardFields = [
    {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
    {key:"vpn-quic-listen",value:"",validation:{type:"listen"}},
    {key:"vpn-udp-listen",value:"0.0.0.0:8445",validation:{type:"listen"}},
    {key:"vpn-tcp-listen",value:"0.0.0.0:8444",validation:{type:"listen"}},
    {key:"vpn-mtu",value:"1280",validation:{type:"integer",min:"576",max:"1500",hint:"576-1500"}},
    {key:"vpn-tls-cert",value:""},
    {key:"vpn-tls-key",value:""},
    {key:"vpn-key-file",value:""},
  ];
  context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
  vm.runInContext(`
    state = {authenticated:true,role:"server"};
    revision = "v1";
    renderConfigFields(wizardFields,{},"server");
  `,context);
  context.api = async (path, options) => {
    if (!options) return {
      "vpn-tls-cert":{path:""}, "vpn-tls-key":{path:""},
      "vpn-key-file":{path:"/srv/shared.key",revision:"k1"},
    };
    const error = new Error("certificate and private key do not match");
    error.fieldErrors = {"vpn-tls-cert":"certificate and private key do not match", "vpn-tls-key":"certificate and private key do not match"};
    throw error;
  };
  await vm.runInContext("openVPNWizard()",context);
  vm.runInContext(`
    vpnWizard.fields.get("vpn-udp-listen").input.value = "bad-listen";
    vpnWizard.fields.get("vpn-mtu").input.value = "9999";
  `,context);
  await elements.get("vpn-wizard-next").listeners.click();
  for (const key of ["vpn-udp-listen","vpn-mtu"]) {
    context.key = key;
    assert.equal(vm.runInContext('vpnWizard.fields.get(key).input["aria-invalid"]',context),"true");
    assert.equal(vm.runInContext('vpnWizard.fields.get(key).error.hidden',context),false);
  }
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-udp-listen").input.focused',context),true);
  vm.runInContext(`
    vpnWizard.fields.get("vpn-udp-listen").input.value = "0.0.0.0:8445";
    vpnWizard.fields.get("vpn-udp-listen").input.listeners.input();
    vpnWizard.fields.get("vpn-mtu").input.value = "1280";
    showVPNWizardStep(2);
  `,context);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-udp-listen").error.hidden',context),true);
  await vm.runInContext('runVPNWizard("apply")',context);
  assert.equal(vm.runInContext('vpnWizard.step',context),0);
  for (const key of ["vpn-tls-cert","vpn-tls-key"]) {
    context.key = key;
    assert.equal(vm.runInContext('vpnWizard.fields.get(key).input["aria-invalid"]',context),"true");
    assert.match(vm.runInContext('vpnWizard.fields.get(key).error.textContent',context),/do not match/);
  }
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mtu").error.hidden',context),true);
  vm.runInContext('vpnWizard.imports.get("key").secret.value = "bad"',context);
  await vm.runInContext('runVPNWizard("key")',context);
  assert.equal(vm.runInContext('vpnWizard.imports.get("key").secret["aria-invalid"]',context),"true");
  assert.match(vm.runInContext('vpnWizard.fields.get("vpn-key-file").error.textContent',context),/64/);
});


test("server wizard requires six password characters when adding an account", async () => {
  const {context, elements} = await page();
  vm.runInContext(`
    state = {authenticated:true,role:"server"}; revision = "v1";
    vpnWizard = {server:true,revision:"v1",fields:new Map(),imports:new Map(),busy:false,serverFilesState:"ready"};
    renderVPNWizardAccount({path:"accounts.json",revision:"a1",accounts:[]});
  `,context);
  elements.get("vpn-wizard").querySelectorAll = () => [];
  elements.get("vpn-wizard-user").value = "alice";
  let saves = 0;
  context.api = async () => {
    saves++;
    return {path:"accounts.json",revision:"a2",accounts:[{username:"alice"}]};
  };
  assert.equal(elements.get("vpn-wizard-password").minLength,6);
  for (const password of ["", "12345", "😀😀😀"]) {
    elements.get("vpn-wizard-password").value = password;
    await vm.runInContext('runVPNWizard("credentials")',context);
    assert.equal(saves,0);
    assert.equal(elements.get("vpn-wizard-password")["aria-invalid"],"true");
    assert.match(elements.get("vpn-wizard-password-error").textContent,/6/);
  }
  elements.get("vpn-wizard-password").value = "123456";
  elements.get("vpn-wizard-password").listeners.input();
  assert.equal(elements.get("vpn-wizard-password-error").hidden,true);
  await vm.runInContext('runVPNWizard("credentials")',context);
  assert.equal(saves,1);
  assert.equal(elements.get("vpn-wizard-password").value,"");
  assert.equal(elements.get("vpn-wizard-password-error").hidden,true);
});

test("VPN account page requires at least six password characters for new server accounts", async () => {
  const {context,elements} = await page();
  context.accounts = {path:"accounts.json",revision:"v1",accounts:[]};
  vm.runInContext('state={authenticated:true,role:"server"};renderVPNAccounts(accounts)',context);
  assert.equal(elements.get("vpn-account-password").minLength,6);
  let saved = 0;
  context.api = async () => { saved++; return {...context.accounts,revision:"v2",accounts:[{username:"alice"}]}; };
  for (const password of ["", "12345", "😀😀😀"]) {
    context.draft = password;
    await vm.runInContext('runVPNAccountAction("save",{action:"create",username:"alice",password:draft})',context);
    assert.equal(saved,0);
    assert.equal(elements.get("vpn-account-password")["aria-invalid"],"true");
    assert.match(elements.get("vpn-account-password-error").textContent,/6/);
  }
  elements.get("vpn-account-password").value="123456";
  elements.get("vpn-account-password").listeners.input();
  assert.equal(elements.get("vpn-account-password-error").hidden,true);
  await vm.runInContext('runVPNAccountAction("save",{action:"create",username:"alice",password:"123456"})',context);
  assert.equal(saved,1);
  assert.equal(elements.get("vpn-account-password").value,"");
  assert.equal(elements.get("vpn-account-password-error").hidden,true);
});

test("server VPN parameters upload certificates and private keys and preserve other drafts", async () => {
  const {context,elements} = await page();
  context.uploadFields = [
    {key:"vpn-tls-cert",value:"old.pem",group:"独立 VPN"},
    {key:"vpn-tls-key",value:"",group:"独立 VPN"},
    {key:"vpn-mtu",value:"1280",group:"独立 VPN"},
  ];
  vm.runInContext('state={authenticated:true,role:"server"};revision="v1";renderConfigFields(uploadFields,{},"server")',context);
  const calls = [];
  context.api = async (path, options) => {
    const body = options ? JSON.parse(options.body) : null;
    calls.push([path,body]);
    if (path === "config") return {revision:"v2",requires_restart:true};
    if (!options) return {"vpn-tls-cert":{path:"/srv/old.pem",revision:"c1"},"vpn-tls-key":{path:""}};
    return {path:body.field === "vpn-tls-cert" ? "/srv/old.pem" : "/srv/new-key.pem", revision:"f2"};
  };
  vm.runInContext('configInputs[2].input.value="1400";configInputs[2].input.listeners.input()',context);
  for (const index of [0,1]) {
    context.index = index;
    await vm.runInContext(`
      var entry = configInputs[index];
      entry.uploadFile.files=[{size:10,text:async()=>"PEM"}];
      entry.uploadFile.listeners.change();
    `,context);
    assert.equal(vm.runInContext('configInputs[index].dirty',context),true);
    assert.equal(vm.runInContext('configInputs[index].saveButton.disabled',context),false);
    assert.equal(vm.runInContext('configInputs[index].uploadButton.disabled',context),false);
  }
  assert.deepEqual(calls,[
    ["vpn-server-files",null],
    ["vpn-server-files",{field:"vpn-tls-cert",revision:"c1",content:"PEM"}],
    ["vpn-server-files",null],
    ["vpn-server-files",{field:"vpn-tls-key",revision:"",content:"PEM",create:true}],
  ]);
  assert.match(elements.get("notice").textContent,/上传完成/);
  await vm.runInContext('saveConfigField(configInputs[1])',context);
  assert.deepEqual(calls.at(-1),["config",{fields:{"vpn-tls-key":"/srv/new-key.pem"},revision:"v1",apply:false}]);
  assert.equal(vm.runInContext('configInputs[2].input.value',context),"1400");
  assert.equal(vm.runInContext('configInputs[2].dirty',context),true);
  vm.runInContext('configInputs[0].input.value="manual.pem";configInputs[0].input.listeners.input()',context);
  assert.equal(vm.runInContext('configInputs[0].uploadButton.disabled',context),true);
  vm.runInContext('renderConfigFields(uploadFields,{},"client")',context);
  assert.equal(vm.runInContext('configInputs.some(entry=>entry.uploadButton)',context),false);
});

test("VPN parameter upload failures keep the path and show an inline error", async () => {
  const {context} = await page();
  vm.runInContext('state={authenticated:true,role:"server"};renderConfigFields([{key:"vpn-tls-key",value:"old.key"}],{},"server")',context);
  context.api = async (path,options) => {
    if (!options) return {"vpn-tls-key":{path:"/srv/old.key",revision:"k1"}};
    throw new Error("请上传有效的未加密 PEM 私钥");
  };
  await vm.runInContext('uploadVPNConfigFile(configInputs[0],{size:3,text:async()=>"bad"})',context);
  assert.equal(vm.runInContext('configInputs[0].input.value',context),"old.key");
  assert.equal(vm.runInContext('configInputs[0].input["aria-invalid"]',context),"true");
  assert.match(vm.runInContext('configInputs[0].error.textContent',context),/PEM/);
  assert.equal(vm.runInContext('configInputs[0].uploadButton.disabled',context),false);
});

test("VPN parameters import manual and file shared keys on both roles without losing other drafts", async () => {
  for (const role of ["server","client"]) {
    const {context,elements} = await page();
    context.role = role;
    vm.runInContext(`
      state={authenticated:true,role};revision="v1";
      renderConfigFields([{key:"vpn-key-file",value:"",group:"独立 VPN"},
        {key:"vpn-mtu",value:"1280",group:"独立 VPN"}],{},role);
      var keyEntry=configInputs.find(entry=>entry.key==="vpn-key-file");
      var mtuEntry=configInputs.find(entry=>entry.key==="vpn-mtu");
      mtuEntry.input.value="1400";mtuEntry.input.listeners.input();
    `,context);
    const calls=[];
    let keyRevision="k1";
    context.api = async (path,options) => {
      const body=options?JSON.parse(options.body):null;
      calls.push([path,body]);
      if (!options) return {"vpn-key-file":{path:"/srv/shared.key",revision:keyRevision}};
      keyRevision="k2";
      return {path:role === "server"?"/srv/shared.key":"/srv/imported.key",revision:keyRevision};
    };
    assert.equal(vm.runInContext('keyEntry.keyImport.method.value',context),"manual");
    assert.equal(vm.runInContext('keyEntry.keyImport.file.hidden',context),true);
    vm.runInContext('keyEntry.keyImport.secret.value="bad"',context);
    await vm.runInContext('importVPNConfigKey(keyEntry)',context);
    assert.equal(calls.length,0);
    assert.equal(vm.runInContext('keyEntry.keyImport.secret["aria-invalid"]',context),"true");
    assert.match(vm.runInContext('keyEntry.error.textContent',context),/64/);
    vm.runInContext('keyEntry.keyImport.secret.value="ab".repeat(32);keyEntry.keyImport.secret.listeners.input()',context);
    await vm.runInContext('importVPNConfigKey(keyEntry)',context);
    assert.equal(vm.runInContext('keyEntry.keyImport.secret.value',context),"");
    assert.equal(vm.runInContext('keyEntry.error.hidden',context),true);
    assert.equal(vm.runInContext('keyEntry.dirty',context),true);
    assert.match(elements.get("notice").textContent,/共享密钥已导入/);
    vm.runInContext(`
      keyEntry.keyImport.secret.value="sensitive-draft";
      keyEntry.keyImport.method.value="file";
      keyEntry.keyImport.method.listeners.change();
      keyEntry.keyImport.file.files=[{size:65,text:async()=>"CD".repeat(32)+"\\n"}];
    `,context);
    assert.equal(vm.runInContext('keyEntry.keyImport.secret.value',context),"");
    assert.equal(vm.runInContext('keyEntry.keyImport.secret.hidden',context),true);
    assert.equal(vm.runInContext('keyEntry.keyImport.file.hidden',context),false);
    await vm.runInContext('importVPNConfigKey(keyEntry)',context);
    assert.equal(vm.runInContext('mtuEntry.input.value',context),"1400");
    assert.equal(vm.runInContext('mtuEntry.dirty',context),true);
    if (role === "server") assert.deepEqual(calls,[
      ["vpn-server-files",null],
      ["vpn-server-files",{field:"vpn-key-file",revision:"k1",content:"ab".repeat(32)}],
      ["vpn-server-files",null],
      ["vpn-server-files",{field:"vpn-key-file",revision:"k2",content:"CD".repeat(32)}],
    ]);
    else assert.deepEqual(calls,[
      ["vpn-client-file",{kind:"key",content:"ab".repeat(32)}],
      ["vpn-client-file",{kind:"key",content:"CD".repeat(32)}],
    ]);
  }
});

test("server wizard validates certificate drafts before step two and account settings before review", async () => {
 const {context,elements}=await page();
 context.wizardFields=[{key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
  {key:"vpn-quic-listen",value:"0.0.0.0:8444"},{key:"vpn-tls-cert",value:""},{key:"vpn-tls-key",value:""}];
 elements.get("vpn-wizard").querySelectorAll=()=>[];
 vm.runInContext('state={authenticated:true,role:"server"};revision="v1";renderConfigFields(wizardFields,{},"server")',context);
 let badCertificate=true, badAccounts=true;
 const stages=[];
 context.api=async(path,options)=>{
  if(path==="vpn-server-files")return {"vpn-tls-cert":{path:""},"vpn-tls-key":{path:""}};
  if(path==="vpn-server-validate"){
   const body=JSON.parse(options.body);stages.push(body.parameters);
   const error=new Error(body.parameters?"bad certificate pair":"missing account file");
   if(body.parameters && badCertificate){error.fieldErrors={"vpn-tls-cert":"bad certificate pair","vpn-tls-key":"bad certificate pair"};throw error;}
   if(!body.parameters && badAccounts){error.fieldErrors={"vpn-accounts-file":"missing account file","vpn-require-account":"missing account file"};throw error;}
   return {ok:true};
  }
  if(path==="vpn-accounts")return {path:"accounts.json",revision:"a1",accounts:[]};
  throw new Error("unexpected request "+path);
 };
 await vm.runInContext('openVPNWizard()',context);
 await elements.get("vpn-wizard-next").listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),0);
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tls-cert").input["aria-invalid"]',context),"true");
 assert.match(elements.get("vpn-wizard-result").textContent,/bad certificate/);
 badCertificate=false;
 await elements.get("vpn-wizard-next").listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),1);
 await elements.get("vpn-wizard-next").listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),2);
 await elements.get("vpn-wizard-skip").listeners.click();
 await elements.get("vpn-wizard-skip").listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),1);
 assert.equal(elements.get("vpn-wizard-result").textContent,"missing account file");
 badAccounts=false;
 await elements.get("vpn-wizard-next").listeners.click();
 await elements.get("vpn-wizard-skip").listeners.click();
 await elements.get("vpn-wizard-skip").listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),4);
 assert.deepEqual(stages,[true,true,false,false]);
});


test("server overview VPN controls require validated applied settings and show readiness reasons", async () => {
 const {context,elements}=await page();
 vm.runInContext('renderVPNControls({role:"server",enabled:false,state:"disabled",can_start:false,start_error:"请先保存并应用配置"})',context);
 assert.equal(elements.get("vpn-controls").hidden,false);
 assert.equal(elements.get("vpn-start").disabled,true);
 assert.equal(elements.get("vpn-stop").disabled,true);
 assert.equal(elements.get("vpn-start-warning").hidden,false);
 assert.match(elements.get("vpn-start-warning").textContent,/保存并应用/);
 let calls=[];
 context.api=async(path)=>{calls.push(path);return {runtime:{vpn:{role:"server",enabled:true,state:path==="vpn-start"?"listening":"stopped",can_start:path!=="vpn-start"}}};};
 await vm.runInContext('controlVPN(true)',context);
 assert.equal(calls.length,0);
 vm.runInContext('renderVPNControls({role:"server",enabled:true,state:"stopped",can_start:true})',context);
 assert.equal(elements.get("vpn-start").disabled,false);
 assert.equal(elements.get("vpn-start-warning").hidden,true);
 await vm.runInContext('controlVPN(true)',context);
 assert.deepEqual(calls,["vpn-start"]);
 assert.equal(elements.get("vpn-start").disabled,true);
 assert.equal(elements.get("vpn-stop").disabled,false);
 await vm.runInContext('controlVPN(false)',context);
 assert.deepEqual(calls,["vpn-start","vpn-stop"]);
 assert.equal(elements.get("vpn-start").disabled,false);
 assert.equal(elements.get("vpn-stop").disabled,true);
 assert.match(elements.get("notice").textContent,/客户端连接已断开/);
});

test("first registration displays the setup token file below its input and clears it after setup", async () => {
 const {context,elements}=await page();
 for(const role of ["client","server"]){
  context.setupRole=role;
  vm.runInContext('state={authenticated:false,role:setupRole,setup_required:true,setup_token_file:"/opt/soft/sgate/conf/"+setupRole+"-setup.token"};renderSignedOut()',context);
  assert.equal(elements.get("token-row").hidden,false);
  assert.equal(elements.get("setup-token-path").textContent,"/opt/soft/sgate/conf/"+role+"-setup.token");
 }
 vm.runInContext('state={authenticated:false,setup_required:false};renderSignedOut()',context);
 assert.equal(elements.get("token-row").hidden,true);
 assert.equal(elements.get("setup-token-path").textContent,"");
});

test("client wizard address button probes draft settings inline without saving or starting VPN", async () => {
 const {context,elements}=await page();
 elements.get("vpn-wizard").querySelectorAll=()=>[];
 context.wizardFields=[
  {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
  {key:"vpn-server",value:"udp://old.example:8445/vpn",validation:{type:"vpn-url"}},
  {key:"vpn-key-file",value:"shared.key"},
  {key:"vpn-network",value:"10.77.0.0/16"},
 ];
 vm.runInContext('state={authenticated:true,role:"client"};revision="v1";renderConfigFields(wizardFields,{},"client");openVPNWizard();showVPNWizardStep(1);vpnWizard.fields.get("vpn-network").input.value="10.88.0.0/16"',context);
 const calls=[];let finish;
 context.api=async(path,options)=>{
  calls.push([path,JSON.parse(options.body)]);
  return new Promise(resolve=>finish=resolve);
 };
 vm.runInContext('vpnWizard.fields.get("vpn-server").input.value="quic://new.example:8444/vpn";updateVPNWizardAddressTest()',context);
 const pending=vm.runInContext('vpnWizard.addressTest.button.listeners.click()',context);
 assert.equal(vm.runInContext('vpnWizard.addressTest.button.disabled',context),true);
 assert.match(vm.runInContext('vpnWizard.addressTest.button.textContent',context),/测试中/);
 await vm.runInContext('runVPNWizard("address-test")',context);
 assert.equal(calls.length,1);
 finish({ok:true,stage:"datagram",elapsed_ms:7});await pending;
 assert.equal(vm.runInContext('vpnWizard.step',context),1);
 assert.equal(vm.runInContext('vpnWizard.addressTest.button.disabled',context),false);
 assert.match(vm.runInContext('vpnWizard.addressTest.result.textContent',context),/VPN 测试成功/);
 assert.deepEqual(calls,[["vpn-test",{fields:{"vpn-server":"quic://new.example:8444/vpn","vpn-network":"10.88.0.0/16"}}]]);
 assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-server").original',context),"udp://old.example:8445/vpn");
 context.api=async()=>({ok:false,stage:"tls",error:"certificate signed by unknown authority",elapsed_ms:3});
 await vm.runInContext('vpnWizard.addressTest.button.listeners.click()',context);
 assert.match(vm.runInContext('vpnWizard.addressTest.result.textContent',context),/unknown authority/);
 context.api=async()=>{throw new Error("should not probe unimported key")};
 vm.runInContext('vpnWizard.imports.get("key").secret.value="ab".repeat(32)',context);
 await vm.runInContext('vpnWizard.addressTest.button.listeners.click()',context);
 assert.match(vm.runInContext('vpnWizard.addressTest.result.textContent',context),/请先导入/);
 vm.runInContext('vpnWizard.fields.get("vpn-server").input.value="";updateVPNWizardAddressTest()',context);
 assert.equal(vm.runInContext('vpnWizard.addressTest.button.disabled',context),true);
});

test("client/server parameter descriptions and VPN wizard help switch languages without using file comments", async () => {
  for (const role of ["client", "server"]) {
    const {context, elements} = await page();
    context.drawChart = () => {};
    context.role = role;
    context.localizedFields = [
      {key:"vpn-mode",value:"only",group:"独立 VPN",description:"VPN mode: English file comment",validation:{type:"enum",choices:["disabled","both","only"],hint:"关闭 / 代理与 VPN 共存 / 仅 VPN；客户端应用配置后需手动启动 VPN，服务端自动监听。"}},
      {key:"vpn-network",value:"10.77.0.0/24",group:"独立 VPN",description:"IPv4 VPN subnet; English file comment",validation:{type:"text",hint:"由 VPN 配置校验器检查；保存不创建网络设备，应用后生效。"}},
      {key:"vpn-key-file",value:"example.key",group:"独立 VPN",description:"Shared key file: English file comment",validation:{type:"file"}},
      {key:"vpn-allow-client-to-client",value:"false",group:"独立 VPN",description:"Allow client communication: English file comment",validation:{type:"boolean",choices:["true","false"],live:true,hint:"布尔值：true 开启，false 关闭。"}},
    ];
    vm.runInContext('state={role}; renderConfigFields(localizedFields,{},role); openVPNWizard()',context);
    const before = vm.runInContext('JSON.stringify(configInputs.filter(e=>e.input).map(e=>[e.key,e.input.value]))',context);
    for (const lang of ["zh-CN","en","zh-CN"]) {
      vm.runInContext(`sgateI18n.setLanguage(${JSON.stringify(lang)})`,context);
      const group = elements.get("config-fields").children.find(item=>item.configSection==="vpn");
      for (const row of configRows(group)) {
        const description = row.children[0].children[1].textContent;
        assert.doesNotMatch(description,/English file comment/);
        if(lang==="en") assert.doesNotMatch(description,/\p{Script=Han}/u);
        else assert.match(description,/\p{Script=Han}/u);
      }
      const help = elements.get(role === "client" ? "vpn-wizard-server-fields" : "vpn-wizard-fields").children.flatMap(item=>[item,...(item.children||[])]);
      const text = vm.runInContext('vpnWizard.fields.get("vpn-network").input["aria-describedby"]',context);
      assert.ok(text.split(" ").includes("vpn-wizard-help-vpn-network"));
      // The wizard's actual help is bound through localText, as are parameter rows.
      const findHelp = items => items.flatMap(item=>[item,...findHelp(item.children||[])]);
      const wizardHelp = findHelp(help).filter(item=>item.id==="vpn-wizard-help-vpn-network")[0];
      assert.ok(wizardHelp);
      if(lang==="en") assert.doesNotMatch(wizardHelp.textContent,/\p{Script=Han}/u);
      else assert.match(wizardHelp.textContent,/\p{Script=Han}/u);
      assert.doesNotMatch(wizardHelp.textContent,/English file comment/);
      assert.equal(vm.runInContext('JSON.stringify(configInputs.filter(e=>e.input).map(e=>[e.key,e.input.value]))',context),before);
      const mode = vm.runInContext('configInputs.find(e=>e.key==="vpn-mode").input',context);
      assert.equal(mode.value,"only");
      assert.match(mode.children.at(-1).textContent,lang==="en"?/VPN only/:/仅 VPN/);
    }
  }
});

test("client whitelist is prominent, editable and saved through VPN settings", async () => {
  const {context,elements} = await page();
  elements.get("traffic-chart").clientWidth = 0;
  context.whitelistFields = [
    {key:"vpn-ip-whitelist",value:"192.0.2.10",group:"独立 VPN",validation:{type:"text"}},
    {key:"vpn-mode",value:"only",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}},
    {key:"vpn-server",value:"quic://vpn.example.com:8444/vpn",group:"独立 VPN",validation:{type:"vpn-url"}},
  ];
  vm.runInContext('state={role:"client"}; renderConfigFields(whitelistFields,{},"client"); revision="r1"',context);
  const order = JSON.parse(vm.runInContext('JSON.stringify(configInputs.map(entry=>entry.key))',context));
  assert.equal(order.indexOf("vpn-ip-whitelist"),order.indexOf("vpn-server")+1);
  const entry = vm.runInContext('configInputs.find(entry=>entry.key==="vpn-ip-whitelist")',context);
  const group = elements.get("config-fields").children.find(item=>item.configSection==="vpn");
  const label = configRow(group,"vpn-ip-whitelist").children[0].children[0];
  assert.equal(label.textContent,"IP 直连白名单");
  assert.match(entry.input.placeholder,/192\.0\.2\.10.*198\.51\.100\.0\/24.*203\.0\.113\.10-203\.0\.113\.20/);
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.equal(label.textContent,"IP bypass whitelist");
  assert.equal(entry.input.value,"192.0.2.10");
  const requests=[];
  context.api=async (_,options)=>{requests.push(JSON.parse(options.body));return {revision:"r"+(requests.length+1)}};
  entry.input.value="192.0.2.10,198.51.100.0/24,203.0.113.10-203.0.113.20";
  entry.input.listeners.input();
  await vm.runInContext('saveConfigField(configInputs.find(entry=>entry.key==="vpn-ip-whitelist"))',context);
  assert.deepEqual(requests[0].fields,{"vpn-ip-whitelist":entry.input.value});
  assert.equal(entry.dirty,false);
  vm.runInContext('openVPNWizard()',context);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-ip-whitelist").input.value',context),entry.input.value);
  assert.match(vm.runInContext('vpnWizard.fields.get("vpn-ip-whitelist").input.placeholder',context),/^Example:/);
  entry.input.value="";
  entry.input.listeners.input();
  await vm.runInContext('saveConfigField(configInputs.find(entry=>entry.key==="vpn-ip-whitelist"))',context);
  assert.deepEqual(requests[1].fields,{"vpn-ip-whitelist":""});
});

test("mesh topology distinguishes live routes, relay hops and advertised links", async () => {
  const { context } = await page();
  context.nodes = [
    {id:"a",self:true,online:true},
    {id:"b",online:true,hops:2,next_hop:"c"},
    {id:"c",online:true,hops:1,relay:true,transport:"udp",topology_known:true,neighbors:["a","b","d","missing","c"]},
    {id:"d",online:false},
    {id:"c",online:false},
  ];
  const model = JSON.parse(vm.runInContext("JSON.stringify(meshTopologyModel(nodes))", context));
  assert.equal(model.nodes.length,4);
  assert.equal(model.self.id,"a");
  assert.deepEqual(model.edges.slice().sort((a,b)=>a.kind.localeCompare(b.kind)),[
    {from:"a",to:"c",kind:"direct",transport:"udp"},
    {from:"c",to:"b",kind:"relay",transport:""},
    {from:"c",to:"d",kind:"reported",transport:""},
  ].sort((a,b)=>a.kind.localeCompare(b.kind)));
  assert.equal(model.nodes.find(n=>n.id==="d").online,false);
});

test("mesh diagram preserves selection across polling and handles unavailable mesh", async () => {
  const { context, elements } = await page();
  context.view = {enabled:true,role:"server",mesh_nodes:[{id:"<a>",self:true,online:true,ip:"10.89.0.1"},{id:"b",online:true,hops:1,transport:"wss"}]};
  vm.runInContext("renderVPNMeshTopology(view)",context);
  const container=elements.get("vpn-mesh-topology");
  assert.equal(container.hidden,false);
  const canvas=container.children[2].children[0];
  const button=canvas.children.find(n=>n.dataset.meshNode==="b");
  button.listeners.click();
  vm.runInContext("renderVPNMeshTopology(view)",context);
  assert.equal(container.children[2].children[0],canvas);
  assert.equal(vm.runInContext("vpnMeshView.selected",context),"b");
  vm.runInContext("view.mesh_nodes[1].online=false; renderVPNMeshTopology(view)",context);
  assert.equal(vm.runInContext("vpnMeshView.selected",context),"b");
  const details=container.children[3].children[1];
  assert.equal(details.children[3].textContent,"本节点不可达");
  vm.runInContext("drawChart = () => {}",context);
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.equal(details.children[3].textContent,"Unreachable from here");
  assert.equal(details.children[11].textContent,"Disabled");
  vm.runInContext('sgateI18n.setLanguage("zh-CN")',context);
  assert.equal(container.children[2].children[0].children[1].children[0].textContent,"<a>");
  vm.runInContext('renderVPNMeshTopology({enabled:true,role:"server",mesh_nodes:[{id:"legacy",online:true}]})',context);
  assert.equal(container.children[1].textContent,"服务端未提供本节点标识，请更新服务端。");
  vm.runInContext('renderVPNMeshTopology({enabled:true,role:"server"})',context);
  assert.equal(container.children[1].textContent,"服务节点组网尚未运行或未配置。");
  vm.runInContext('renderVPNMeshTopology({enabled:true,role:"client"})',context);
  assert.equal(container.hidden,true);
});

test("mesh layout keeps the local node visible as the membership grows to 64", async () => {
  const {context} = await page();
  vm.runInContext(`
    const local = {id:"self",self:true,online:true};
    renderVPNMeshTopology({enabled:true,role:"server",mesh_nodes:[local]});
    const oldY = vpnMeshView.positions.get("self").y;
    const oldScroll = vpnMeshView.scroll.scrollTop;
    renderVPNMeshTopology({enabled:true,role:"server",mesh_nodes:[local,...Array.from({length:63},(_,i)=>({id:"node-"+i,online:true,hops:1}))]});
    if(vpnMeshView.positions.size !== 64 || vpnMeshView.positions.get("self").y-vpnMeshView.scroll.scrollTop !== oldY-oldScroll) throw new Error("local node lost its viewport position");
  `,context);
});

for (const role of ["client", "server"]) test(`${role} VPN categories cover current options in small, translated groups`, async () => {
  const {context,elements} = await page();
  const source = fs.readFileSync(path.join(__dirname,"../internal/vpn/settings.go"),"utf8").split("var legacyServerFileOptions")[0];
  const [common, rest] = source.split('if role == "server"');
  const split = rest.indexOf('\n\treturn append(s,');
  const roleSource = common + (role === "server" ? rest.slice(0,split) : rest.slice(split));
  const keys = [...roleSource.matchAll(/(?:Setting)?\{\s*"(vpn-[\w-]+)"/g)].map(match=>match[1]);
  assert.ok(keys.length>20);
  context.options = keys.map(key=>({key,value:"",group:"独立 VPN"}));
  vm.runInContext(`renderConfigFields(options,{},${JSON.stringify(role)}); drawChart=()=>{}`,context);
  const group=elements.get("config-fields").children.find(item=>item.configSection==="vpn");
  const categories=configCategories(group);
  assert.equal(configRows(group).length,keys.length-(role==="server"?2:0));
  assert.equal(vm.runInContext('configInputs.filter(e=>e.key.startsWith("vpn-")).length',context),keys.length);
  assert.equal(categories[0].dataset.vpnCategory,"basic");
  for(const category of categories){
    assert.ok(configRows(category).length>=1 && configRows(category).length<=5,category.children[0].textContent);
    assert.notEqual(category.dataset.vpnCategory,"other");
    assert.equal(category.open,category.dataset.vpnCategory==="basic");
  }
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  for(const category of categories) assert.doesNotMatch(category.children[0].textContent,/\p{Script=Han}/u);
  assert.equal(vm.runInContext('configEdits && Object.keys(configEdits()).length',context),0);
});

test("VPN categories retain role-specific expansion, expose unknown fields and reveal invalid drafts", async () => {
  const {context,elements} = await page();
  context.options=[{key:"vpn-mode",value:"only",group:"独立 VPN"},{key:"vpn-mtu",value:"1280",group:"独立 VPN",validation:{type:"integer",min:576,max:1500}},{key:"vpn-future-setting",value:"keep",group:"独立 VPN"}];
  vm.runInContext('renderConfigFields(options,{},"client")',context);
  const getCategories=()=>configCategories(elements.get("config-fields").children.find(item=>item.configSection==="vpn"));
  let categories=getCategories();
  assert.equal(categories.at(-1).dataset.vpnCategory,"other");
  categories[1].open=true;categories[1].listeners.toggle();
  vm.runInContext('renderConfigFields(options,{},"server")',context);
  assert.equal(getCategories()[1].open,false);
  vm.runInContext('renderConfigFields(options,{},"client")',context);
  assert.equal(getCategories()[1].open,true);
  const entry=vm.runInContext('configInputs.find(e=>e.key==="vpn-mtu")',context);
  entry.groups.forEach(group=>group.open=false);
  entry.input.value="invalid";entry.dirty=true;
  vm.runInContext('validateConfigForm()',context);
  assert.ok(entry.groups.every(group=>group.open));
  assert.equal(entry.input.focused,true);
  entry.groups.forEach(group=>group.open=false);
  vm.runInContext('showConfigSaveError({message:"invalid",fieldErrors:{"vpn-mtu":"无效参数"}})',context);
  assert.ok(entry.groups.every(group=>group.open));
  assert.equal(entry.input.value,"invalid");
});

for (const role of ["client","server"]) test(`${role} ICE help opens locally without altering drafts and translates its concepts`, async () => {
  const {context,elements}=await page();
  context.options=[{key:"vpn-peer-mode",value:"auto",group:"独立 VPN"},{key:"vpn-ice-policy",value:"all",group:"独立 VPN"},{key:"vpn-turn-listen",value:"",group:"独立 VPN"}];
  vm.runInContext(`renderConfigFields(options,{},${JSON.stringify(role)}); drawChart=()=>{}`,context);
  const group=elements.get("config-fields").children.find(item=>item.configSection==="vpn");
  const peers=configCategories(group).find(item=>item.dataset.vpnCategory==="peers");
  const link=peers.children.find(item=>item.className==="vpn-ice-help-link");
  assert.equal(link.href,"#vpn-ice-help");
  assert.equal(link["aria-haspopup"],"dialog");
  const dialog=vm.runInContext('$("vpn-ice-help")',context);let opens=0,prevented=0;
  dialog.showModal=()=>{dialog.open=true;opens++};dialog.close=()=>{dialog.open=false};
  vm.runInContext('const edited=configInputs.find(e=>e.key==="vpn-peer-mode");edited.input.value="relay";edited.dirty=true',context);
  const edits=vm.runInContext('JSON.stringify(configEdits())',context);
  context.api=()=>{throw new Error("help must not call the backend")};
  link.listeners.click({preventDefault(){prevented++}});
  link.listeners.click({preventDefault(){prevented++}});
  assert.equal(opens,1);assert.equal(prevented,2);
  const body=elements.get("vpn-ice-help-body");
  const texts=item=>[item.textContent||"",...item.children.flatMap(texts)];
  assert.match(texts(body).join(" "),/RFC 8445.*STUN.*TURN/s);
  assert.match(texts(body).join(" "),/vpn-peer-mode = auto/);
  assert.match(texts(body).join(" "),/回退到原 VPN 服务端中转/);
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.doesNotMatch(texts(body).join(" "),/\p{Script=Han}/u);
  assert.equal(vm.runInContext('JSON.stringify(configEdits())',context),edits);
  elements.get("vpn-ice-help-close").listeners.click();
  assert.equal(dialog.open,false);
});

test("client wizard keeps automatic ICE simple and reveals custom settings and errors", async () => {
  for (const path of ["", "/etc/sgate/ice.json"]) {
    const {context}=await page();
    context.path=path;
    context.document.getElementById("vpn-wizard-p2p").replaceChildren=function(...children){this.children=children;};
    vm.runInContext(`
      state={role:"client"};renderConfigFields([
        {key:"vpn-server",value:"quic://vpn.example.com:8444/vpn"},
        {key:"vpn-peer-mode",value:"auto",validation:{choices:["auto","relay"]}},
        {key:"vpn-ice-policy",value:"all",validation:{choices:["all","relay","legacy"]}},
        {key:"vpn-ice-servers-file",value:path}
      ],{},"client");openVPNWizard()
    `,context);
    const panel=context.document.getElementById("vpn-wizard-p2p").children[1].children.at(-1);
    const fields=vm.runInContext("vpnWizard.fields",context);
    const file=fields.get("vpn-ice-servers-file"), policy=fields.get("vpn-ice-policy").input;
    assert.equal(!!panel.open,!!path);
    assert.match(panel.children[0].textContent,path ? /已指定配置文件/ : /自动（推荐）/);
    assert.equal(file.input.value,path);
    file.input.value=""; file.input.listeners.input();
    policy.value="relay"; policy.listeners.change();
    assert.match(panel.children[1].textContent,/不尝试直连/);
    panel.open=false; file.reveal(); assert.equal(panel.open,true);
    const mode=fields.get("vpn-peer-mode").input;
    mode.value="relay"; mode.listeners.change(); assert.equal(panel.hidden,true);
    mode.value="auto"; mode.listeners.change(); assert.equal(panel.hidden,false);
    assert.equal(policy.value,"relay");
  }
});

test("ICE upload fills a draft from the help example, invalid uploads keep that draft", async () => {
  const {context}=await page();
  context.document.getElementById("vpn-wizard").querySelectorAll=()=>[];
  context.document.getElementById("config-parameter-help").showModal=()=>{};
  vm.runInContext(`
    state={role:"client"};renderConfigFields([
      {key:"vpn-server",value:"quic://vpn.example.com:8444/vpn"},
      {key:"vpn-peer-mode",value:"auto"},
      {key:"vpn-ice-servers-file",value:""}
    ],{},"client");openVPNWizard();
    showConfigParameterHelp({key:"vpn-ice-servers-file"},"client");
  `,context);
  const example=context.document.getElementById("config-parameter-help-body").children.find(e=>e.className==="ice-json-example").textContent;
  assert.equal(JSON.parse(example)[1].urls.length,2);
  const field=vm.runInContext('vpnWizard.fields.get("vpn-ice-servers-file")',context);
  const picker=field.row.children[1].children[2];
  const calls=[];
  context.api=async (url,options)=>{calls.push([url,JSON.parse(options.body)]);return {path:"/conf/ice.json"};};
  picker.files=[{size:example.length,text:async()=>example}];
  await picker.listeners.change();
  assert.deepEqual(calls,[["vpn-client-file",{kind:"ice",content:example}]]);
  assert.equal(field.input.value,"/conf/ice.json");
  picker.files=[{size:65537}];
  await picker.listeners.change();
  assert.equal(calls.length,1);
  assert.equal(field.input.value,"/conf/ice.json");
});

test("client wizard links ICE strategy to the shared explanation", async () => {
  const {context}=await page();
  vm.runInContext(`state={role:"client"};renderConfigFields([
    {key:"vpn-mode",value:"only",group:"独立 VPN"},
    {key:"vpn-server",value:"quic://example.com:8444/vpn",group:"独立 VPN"},
    {key:"vpn-ice-policy",value:"all",group:"独立 VPN"}
  ],{},"client");openVPNWizard()`,context);
  const row=vm.runInContext('vpnWizard.fields.get("vpn-ice-policy").row',context);
  assert.ok(row.children.some(child=>child.className==="vpn-ice-help-link"));
});

test("mesh switch saves a boolean while preserving node settings and default examples", async () => {
  const {context,elements}=await page();
  context.options=[
    {key:"vpn-mesh-enabled",value:"false",default:"false",group:"独立 VPN",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-mesh-node-id",value:"",default:"",example:"server-a",group:"独立 VPN"},
    {key:"vpn-mesh-listen",value:"0.0.0.0:8447",default:"0.0.0.0:8447",group:"独立 VPN"},
    {key:"vpn-mesh-members-file",value:"my-members.json",default:"",example:"mesh-members.json",group:"独立 VPN"}
  ];
  vm.runInContext('state={role:"server"};revision="r1";renderConfigFields(options,{},"server");drawChart=()=>{}',context);
  const toggle=vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-enabled")',context);
  assert.equal(toggle.input.type,"checkbox");assert.equal(toggle.input.role,"switch");assert.equal(toggle.input.checked,false);
  const group=elements.get("config-fields").children.find(item=>item.configSection==="vpn");
  const idRow=configRow(group,"vpn-mesh-node-id"), listenRow=configRow(group,"vpn-mesh-listen");
  assert.match(idRow.children[0].children[1].textContent,/默认值：未设置.*示例：server-a/);
  assert.match(listenRow.children[0].children[1].textContent,/默认值：0.0.0.0:8447/);
  assert.equal(idRow.children[1].children[0].value,"");assert.equal(idRow.children[1].children[0].placeholder,"server-a");
  toggle.input.checked=true;toggle.input.listeners.input();
  assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(configEdits())',context)),{"vpn-mesh-enabled":"true"});
  const calls=[];context.api=async(_,options)=>{calls.push(JSON.parse(options.body));return {revision:"r2"}};
  await vm.runInContext('saveConfigField(configInputs.find(e=>e.key==="vpn-mesh-enabled"))',context);
  assert.deepEqual(calls[0].fields,{"vpn-mesh-enabled":"true"});
  assert.equal(toggle.input.checked,true);assert.equal(toggle.dirty,false);
  toggle.input.checked=false;toggle.input.listeners.input();
  assert.deepEqual(JSON.parse(vm.runInContext('JSON.stringify(configEdits())',context)),{"vpn-mesh-enabled":"false"});
  assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-members-file").input.value',context),"my-members.json");
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.match(idRow.children[0].children[1].textContent,/Default: Not set.*Example: server-a/);
});

test("TURN online editor keeps existing passwords on the server and saves added accounts", async () => {
 const {context,elements}=await page();
 vm.runInContext('renderConfigFields([{key:"vpn-turn-accounts-file",value:"turn.json",group:"独立 VPN"}],{},"server")',context);
 const dialog=vm.runInContext('$("vpn-managed-file")',context);dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false;dialog.listeners.close()};
 const calls=[];context.api=async(path,options)=>{if(!options)return {path:"turn.json",revision:"v1",users:[{username:"alice",has_password:true}]};calls.push(JSON.parse(options.body));return {path:"turn.json",revision:"v2"}};
 await vm.runInContext('openVPNManagedFile(configInputs.find(e=>e.key==="vpn-turn-accounts-file"))',context);
 const model=vm.runInContext('vpnManagedEditor',context);
 assert.equal(model.rows[0].inputs.password.value,"");assert.equal(model.rows[0].inputs.username.readOnly,true);
 elements.get("vpn-managed-file-add").listeners.click();
 model.rows[1].inputs.username.value="bob";model.rows[1].inputs.password.value="temporary-test-password";
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.deepEqual(calls[0],{field:"vpn-turn-accounts-file",revision:"v1",users:[{username:"alice",password:"",keep_password:true},{username:"bob",password:"temporary-test-password",keep_password:false}]});
 assert.equal(dialog.open,false);assert.equal(elements.get("vpn-managed-file-rows").children.length,0);
});

test("mesh editor reopens its saved draft and rejects manually changed paths", async () => {
 const {context,elements}=await page();
 vm.runInContext('renderConfigFields([{key:"vpn-mesh-members-file",value:"",group:"独立 VPN"}],{},"server")',context);
 const dialog=vm.runInContext('$("vpn-managed-file")',context);dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false;dialog.listeners.close()};
 let saved;context.api=async(path,options)=>{if(!options)return {path:""};saved=JSON.parse(options.body);return {path:"/config/members-1.json",revision:"v1"}};
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 const row=vm.runInContext('vpnManagedEditor.rows[0]',context);
 row.inputs.id.value="server-a";
 row.endpointItems[0].input.listeners.paste({preventDefault(){},clipboardData:{getData:()=>"quic://192.0.2.10:8447, tcp://192.0.2.10:8447"}});
 assert.equal(row.endpointItems.length,2);
 row.inputs.relay.checked=true;
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.equal(saved.create,true);assert.deepEqual(saved.members,[{id:"server-a",endpoints:["quic://192.0.2.10:8447","tcp://192.0.2.10:8447"],relay:true,key:"",keep_key:false}]);
 assert.equal(vm.runInContext('configInputs[0].input.value',context),"/config/members-1.json");
 context.api=async(path,options)=>{
  if(!options){assert.equal(path,"vpn-server-files?field=vpn-mesh-members-file&path=%2Fconfig%2Fmembers-1.json");return {path:"/config/members-1.json",revision:"v1",members:[{id:"server-a",endpoints:["tcp://192.0.2.10:8447"]}],member_keys:{"server-a":true}};}
  saved=JSON.parse(options.body);return {path:"/config/members-1.json",revision:"v2"};
 };
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 assert.equal(vm.runInContext('vpnManagedEditor.rows[0].inputs.id.value',context),"server-a");
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.equal(saved.path,"/config/members-1.json");assert.equal(saved.revision,"v1");assert.equal(saved.create,undefined);assert.equal(saved.members[0].keep_key,true);
 vm.runInContext('configInputs[0].input.value="/arbitrary.json"',context);
 context.api=()=>{throw new Error("must not open manually changed path")};
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 assert.match(vm.runInContext('configInputs[0].error.textContent',context),/先保存文件路径/);
 assert.equal(vm.runInContext('configInputs[0].uploadFile.accept',context),".json,application/json");
});

test("client VPN mode saves independently before the endpoint exists", async () => {
 const {context}=await page();
 vm.runInContext('renderConfigFields([{key:"vpn-mode",value:"disabled",group:"独立 VPN",validation:{type:"enum",choices:["disabled","both","only"]}},{key:"vpn-server",value:"",group:"独立 VPN",validation:{type:"vpn-url"}}],{},"client");configInputs.find(e=>e.key==="vpn-mode").input.value="both";configInputs.find(e=>e.key==="vpn-mode").input.listeners.input()',context);
 let payload;context.api=async(_,options)=>{payload=JSON.parse(options.body);return {revision:"r2",requires_restart:true}};
 await vm.runInContext('saveConfigField(configInputs.find(e=>e.key==="vpn-mode"))',context);
 assert.deepEqual(payload.fields,{"vpn-mode":"both"});
 assert.equal(vm.runInContext('validateConfigForm(null,true,true)',context),false);
});

test("failed mesh activation focuses its missing dependency and still allows independent repair", async () => {
 const {context}=await page();
 vm.runInContext('revision="r1";renderConfigFields([{key:"vpn-mesh-enabled",value:"false",group:"独立 VPN",validation:{type:"boolean"}},{key:"vpn-mesh-members-file",value:"missing.json",group:"独立 VPN"}],{},"server")',context);
 const toggle=vm.runInContext('configInputs[0]',context),members=vm.runInContext('configInputs[1]',context);
 members.input.scrollIntoView=()=>{members.input.scrolled=true};members.groups.forEach(group=>group.open=false);
 toggle.input.checked=true;toggle.input.listeners.input();
 context.api=async()=>{const error=new Error("读取组网成员表失败");error.fieldErrors={"vpn-mesh-members-file":"成员表不存在，请先创建或上传成员表"};throw error};
 await vm.runInContext('saveConfigField(configInputs[0])',context);
 assert.equal(members.input.focused,true);assert.equal(members.input.scrolled,true);assert.ok(members.groups.every(group=>group.open));
 assert.match(members.error.textContent,/成员表不存在/);assert.equal(toggle.dirty,true);
 let payload;context.api=async(_,options)=>{payload=JSON.parse(options.body);return {revision:"r2",requires_restart:true}};
 members.input.value="created-later.json";members.input.listeners.input();
 await vm.runInContext('saveConfigField(configInputs[1])',context);
 assert.deepEqual(payload.fields,{"vpn-mesh-members-file":"created-later.json"});assert.equal(toggle.dirty,true);assert.equal(members.dirty,false);
});

test("server VPN purpose families cover fields once and keep all error ancestors visible", async () => {
 const {context,elements}=await page();
 context.options=["vpn-mode","vpn-mtu","vpn-noise-rate","vpn-tls-cert","vpn-accounts-file","vpn-peer-listen","vpn-mesh-enabled","vpn-mesh-members-file","vpn-mesh-ca","vpn-turn-listen","vpn-turn-accounts-file","vpn-future-setting"].map(key=>({key,value:key==="vpn-mode"?"only":"",group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(options,{},"server");drawChart=()=>{}',context);
 const root=elements.get("config-fields").children.find(group=>group.configSection==="vpn");
 let families=root.children.filter(group=>group.className==="config-family");
 assert.deepEqual(families.map(group=>group.dataset.vpnFamily),["base","clients","mesh","turn"]);
 assert.equal(configRows(root).length,context.options.length);
 assert.equal(families[0].open,true);assert.ok(families.slice(1).every(group=>!group.open));
 const expected={"vpn-mode":"base","vpn-mtu":"base","vpn-noise-rate":"base","vpn-tls-cert":"clients","vpn-accounts-file":"clients","vpn-peer-listen":"clients","vpn-mesh-enabled":"mesh","vpn-mesh-members-file":"mesh","vpn-mesh-ca":"mesh","vpn-turn-listen":"turn","vpn-turn-accounts-file":"turn","vpn-future-setting":"base"};
 for(const [key,family] of Object.entries(expected))assert.equal(vm.runInContext(`configInputs.find(e=>e.key===${JSON.stringify(key)}).groups[1].dataset.vpnFamily`,context),family,key);
 const entry=vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-ca")',context);
 assert.equal(entry.groups.length,3);entry.groups.forEach(group=>group.open=false);
 vm.runInContext('showConfigSaveError({message:"invalid",fieldErrors:{"vpn-mesh-ca":"CA 文件不存在"}})',context);
 assert.ok(entry.groups.every(group=>group.open));assert.equal(entry.input.focused,true);
 assert.equal(families[1].open,false);assert.equal(families[3].open,false);
 for(const family of families)family.listeners.toggle();
 vm.runInContext('sgateI18n.setLanguage("en")',context);
 for(const family of families){assert.doesNotMatch(family.children[0].textContent,/\p{Script=Han}/u);assert.doesNotMatch(family.children[1].textContent,/\p{Script=Han}/u)}
 vm.runInContext('renderConfigFields(options,{},"server")',context);
 families=elements.get("config-fields").children.find(group=>group.configSection==="vpn").children.filter(group=>group.className==="config-family");
 assert.equal(families[2].open,true);assert.equal(families[1].open,false);
});


test("parameter help preserves drafts and secrets, navigates related fields and translates", async () => {
  const {context,elements}=await page();
  context.helpOptions=[
    {key:"vpn-mesh-enabled",value:"false",default:"false",group:"独立 VPN",validation:{type:"boolean"}},
    {key:"vpn-mesh-node-id",value:"node-a",group:"独立 VPN"},
    {key:"vpn-mesh-key",value:"secret-private-key",default:"secret-default",secret:true,group:"独立 VPN"},
    {key:"vpn-mesh-cert",value:"certificate.pem",group:"独立 VPN"},
    {key:"vpn-turn-accounts-file",value:"accounts.json",group:"独立 VPN"},
  ];
  vm.runInContext('renderConfigFields(helpOptions,{},"server");drawChart=()=>{};configInputs[1].input.value="draft-node";configInputs[1].input.listeners.input()',context);
  const before=vm.runInContext('JSON.stringify(configEdits())',context);
  const dialog=vm.runInContext('$("config-parameter-help")',context);
  dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false};
  const flatten=node=>[node,...node.children.flatMap(flatten)];
  const links=flatten(elements.get("config-fields")).filter(node=>node.className==="config-parameter-help-link");
  assert.equal(links.length,context.helpOptions.length);
  let prevented=false,stopped=false;
  links.find(link=>link.dataset.parameter==="vpn-mesh-key").listeners.click({preventDefault(){prevented=true},stopPropagation(){stopped=true}});
  assert.ok(prevented&&stopped&&dialog.open);
  const content=()=>flatten(elements.get("config-parameter-help-body")).map(node=>node.textContent||"").join(" ");
  assert.match(content(),/DNS SAN/);assert.doesNotMatch(content(),/secret-private-key|secret-default/);
  const related=flatten(elements.get("config-parameter-help-body")).find(node=>node.textContent==="vpn-mesh-cert");
  related.listeners.click({preventDefault(){}});
  assert.match(elements.get("config-parameter-help-title").textContent,/vpn-mesh-cert/);
  assert.equal(elements.get("config-parameter-help-back").hidden,false);
  elements.get("config-parameter-help-back").listeners.click();
  assert.match(elements.get("config-parameter-help-title").textContent,/vpn-mesh-key/);
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.doesNotMatch(content(),/\p{Script=Han}/u);
  assert.equal(links[0].textContent,"Help");
  elements.get("config-parameter-help-close").listeners.click();assert.equal(dialog.open,false);
  assert.equal(vm.runInContext('JSON.stringify(configEdits())',context),before);
});

test("documented configuration metadata has detailed help topics for both roles", async t => {
  const report=process.env.SGATE_CONFIG_RULES_REPORT;
  if(!report){t.skip("set SGATE_CONFIG_RULES_REPORT for backend metadata");return}
  const {context}=await page();
  const metadata=JSON.parse(fs.readFileSync(report,"utf8"));
  const fields=(Array.isArray(metadata)?metadata:Object.values(metadata)).flatMap(item=>item.fields || [item]);
  assert.ok(fields.length>100);
  for(const field of fields.filter(field=>field?.key)) {
    context.helpKey=field.key;
    assert.ok(vm.runInContext('parameterHelpTopics.some(topic=>topic[0].split(" ").includes(helpKey))',context),field.key);
  }
});

async function optionalServerWizardPage(existing = false) {
  const pageState = await page(), {context,elements} = pageState;
  context.options = [
    {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
    {key:"vpn-quic-listen",value:"0.0.0.0:8444",validation:{type:"listen"}},
    {key:"vpn-mesh-enabled",value:"false",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-mesh-node-id",value:""},
    {key:"vpn-mesh-listen",value:"0.0.0.0:8447",validation:{type:"listen"}},
    {key:"vpn-mesh-members-file",value:""},
    {key:"vpn-mesh-access-file",value:""},
    {key:"vpn-mesh-ca",value:"mesh-default/mesh-ca.pem"},
    {key:"vpn-mesh-cert",value:"mesh-default/server-a.pem"},
    {key:"vpn-mesh-key",value:"mesh-default/server-a.key"},
    {key:"vpn-allow-client-to-client",value:"false",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-peer-listen",value:"",validation:{type:"listen"}},
    {key:"vpn-peer-advertise",value:"",validation:{type:"address"}},
    {key:"vpn-turn-listen",value:"",validation:{type:"listen"}},
    {key:"vpn-turn-accounts-file",value:""},
  ].map(field=>({...field,group:"独立 VPN"}));
  if (existing) for (const field of context.options) {
    if (["vpn-mesh-enabled", "vpn-allow-client-to-client"].includes(field.key)) field.value = "true";
    if (field.key === "vpn-peer-listen") field.value = "127.0.0.1:9446";
  }
  elements.get("vpn-wizard").querySelectorAll=()=>[];
  vm.runInContext('state={authenticated:true,role:"server"};revision="v1";renderConfigFields(options,{},"server");drawChart=()=>{}',context);
  const calls=[];context.api=async(path,options)=>{
    const body=options?JSON.parse(options.body):null;calls.push([path,body]);
    if(path==="vpn-server-files")return {};
    if(path==="vpn-accounts")return {revision:"a1",accounts:[]};
    if(path==="vpn-server-validate")return {ok:true};
    if(path==="config")return {revision:"v2",applied:true,requires_restart:false};
    throw new Error("unexpected request: "+path);
  };
  await vm.runInContext('openVPNWizard()',context);
  return {...pageState,calls};
}

test("server wizard skips optional mesh and P2P without saving their drafts or changing existing features",async()=>{
  for (const existing of [false, true]) {
  const {context,elements,calls}=await optionalServerWizardPage(existing);
  assert.equal(vm.runInContext('vpnWizard.fields.has("vpn-mesh-access-file")||vpnWizard.fields.has("vpn-mesh-members-file")',context),false);
  assert.equal(elements.get("vpn-wizard-mesh-reminder").hidden,true);
  const next=elements.get("vpn-wizard-next").listeners.click;
  await next();await next();
  assert.equal(vm.runInContext('vpnWizard.step',context),2);
  vm.runInContext('vpnWizard.fields.get("vpn-mesh-listen").input.value="invalid ignored draft";vpnWizard.fields.get("vpn-peer-listen").input.value="invalid ignored draft";vpnWizard.fields.get("vpn-peer-advertise").input.value="invalid ignored draft"',context);
  await elements.get("vpn-wizard-skip").listeners.click();
  assert.equal(vm.runInContext('vpnWizard.step',context),3);
  await elements.get("vpn-wizard-skip").listeners.click();
  assert.equal(vm.runInContext('vpnWizard.step',context),4);
  assert.equal(elements.get("vpn-wizard-finish").hidden,false);
  assert.match(elements.get("vpn-wizard-optional-summary").children[0].textContent,/跳过/);
  assert.equal(calls.filter(([path])=>path==="config").length,0);
  await elements.get("vpn-wizard-apply").listeners.click();
  assert.deepEqual(calls.find(([path])=>path==="config")[1].fields,{});
  assert.equal(vm.runInContext('vpnWizard.step',context),5);
  assert.equal(elements.get("vpn-wizard-overview").hidden,false);
  assert.equal(elements.get("vpn-wizard-mesh-reminder").hidden,false);
  assert.equal(elements.get("vpn-wizard-mesh-settings").hidden,false);
  await elements.get("vpn-wizard-mesh-settings").listeners.click();
  const entry=vm.runInContext('configInputs.find(item=>item.key==="vpn-mesh-access-file")',context);
  assert.equal(entry.input.focused,true);assert.ok(entry.groups.every(group=>group.open));
  }
});

test("server wizard configures mesh and P2P, locates optional errors and retains drafts when going back",async()=>{
  const {context,elements}=await optionalServerWizardPage();
  vm.runInContext('showVPNWizardStep(2);vpnWizard.optional[2].value="configure";vpnWizard.optional[2].listeners.change();vpnWizard.fields.get("vpn-mesh-node-id").input.value="node-a"',context);
  await elements.get("vpn-wizard-next").listeners.click();
  assert.equal(vm.runInContext('vpnWizard.step',context),3);
  vm.runInContext('vpnWizard.optional[3].value="configure";vpnWizard.optional[3].listeners.change();vpnWizard.fields.get("vpn-peer-advertise").input.value="p2p.example.com:9446"',context);
  let edits=JSON.parse(vm.runInContext('JSON.stringify(vpnWizardEdits())',context));
  assert.equal(edits["vpn-mesh-enabled"],undefined);assert.equal(edits["vpn-mesh-node-id"],"node-a");
  assert.equal(edits["vpn-allow-client-to-client"],"true");assert.equal(edits["vpn-peer-listen"],"0.0.0.0:8446");
  assert.equal(edits["vpn-peer-advertise"],"p2p.example.com:9446");
  const fail=new Error("invalid member identity");fail.fieldErrors={"vpn-mesh-node-id":"identity mismatch"};context.failure=fail;
  vm.runInContext('showVPNWizardFieldErrors(failure)',context);
  assert.equal(vm.runInContext('vpnWizard.step',context),2);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-node-id").input.focused',context),true);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-peer-listen").input.value',context),"0.0.0.0:8446");
  const turnFail=new Error("bad TURN port");turnFail.fieldErrors={"vpn-turn-listen":"bad listener"};context.failure=turnFail;
  vm.runInContext('showVPNWizardFieldErrors(failure)',context);
  assert.equal(vm.runInContext('vpnWizard.step',context),3);
  assert.equal(vm.runInContext('vpnWizard.optional[3].fields.turn.open',context),true);
  vm.runInContext('sgateI18n.setLanguage("en")',context);
  assert.doesNotMatch(elements.get("vpn-wizard-step").textContent,/\p{Script=Han}/u);
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-node-id").input.value',context),"node-a");
});

for(const managedKey of ["vpn-turn-accounts-file"]) test(`server wizard ${managedKey} reopens saved draft without applying settings`,async()=>{
  const {context,elements,calls}=await optionalServerWizardPage();
  context.api=async(path,options)=>{
    const body=options?JSON.parse(options.body):null;calls.push([path,body]);
    if(path===`vpn-server-files?field=${managedKey}`)return {path:"",users:[]};
    if(path===`vpn-server-files?field=${managedKey}&path=%2Fsrv%2Fnew-turn.json`)return {path:"/srv/new-turn.json",revision:"file-v1",users:[{username:"turn-user",has_password:true}],access:[{id:"node-b",ip:"192.0.2.20",has_key:true}],members:[{id:"node-b",endpoints:["tcp://192.0.2.20:8447"]}],member_keys:{"node-b":true}};
    if(path==="vpn-server-files"&&options)return {path:"/srv/new-turn.json",revision:"file-v1"};
    throw new Error("unexpected request: "+path);
  };
  const dialog=elements.get("vpn-managed-file");dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false};
  context.managedKey=managedKey;
  await vm.runInContext('vpnWizard.fields.get(managedKey).row.children[1].children[3].listeners.click()',context);
  vm.runInContext('for(const [key,input] of Object.entries(vpnManagedEditor.rows[0].inputs))input.value=key==="username"?"turn-user":key==="password"?"temporary-password":key==="id"?"node-b":key==="ip"?"192.0.2.20":key==="key"?"a1".repeat(32):key==="endpoints"?"tcp://192.0.2.20:8447":""',context);
  await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
  assert.equal(vm.runInContext('vpnWizard.fields.get(managedKey).input.value',context),"/srv/new-turn.json");
  await vm.runInContext('vpnWizard.fields.get(managedKey).row.children[1].children[3].listeners.click()',context);
  assert.equal(dialog.open,true);
  await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
  assert.equal(calls.at(-1)[1].path,"/srv/new-turn.json");
  assert.equal(calls.at(-1)[1].create,undefined);
  assert.equal(calls.some(([path])=>path==="config"),false);
  vm.runInContext('vpnWizard.optional[2].value="configure";vpnWizard.optional[2].listeners.change();vpnWizard.optional[3].value="configure";vpnWizard.optional[3].listeners.change()',context);
  assert.equal(JSON.parse(vm.runInContext('JSON.stringify(vpnWizardEdits())',context))[managedKey],"/srv/new-turn.json");
});

async function meshProbeEditorPage() {
 const state=await page(),{context,elements}=state;
 context.fields=[{key:"vpn-mesh-members-file",value:""},{key:"vpn-network",value:"10.89.0.0/16"},{key:"vpn-mesh-network",value:"10.89.1.0/24"},{key:"vpn-mesh-ca",value:"draft-ca.pem"},{key:"vpn-mesh-cert",value:"draft-cert.pem"},{key:"vpn-mesh-key",value:"draft-key.pem"}].map(field=>({...field,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(fields,{},"server");drawChart=()=>{}',context);
 const dialog=vm.runInContext('$("vpn-managed-file")',context);dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false;dialog.listeners.close()};
 context.api=async()=>({path:"",members:[{id:"server-b",endpoints:["quic://192.0.2.20:8447","tcp://192.0.2.20:8447"]}]});
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 return {...state,row:vm.runInContext('vpnManagedEditor.rows[0]',context)};
}

test("mesh endpoint rows add, remove and probe in order without saving",async()=>{
 const {context,row}=await meshProbeEditorPage();
 const items=row.endpointItems, add=row.endpointField.children[2].children[0];
 assert.deepEqual(Array.from(items,x=>x.input.value),["quic://192.0.2.20:8447","tcp://192.0.2.20:8447"]);
 const calls=[];
 context.api=async(path,options)=>{calls.push([path,JSON.parse(options.body).endpoints]);return {results:[]}};
 row.probeResults.hidden=false;
 add.listeners.click();
 assert.equal(items.length,3);
 assert.equal(items[2].input.focused,true);
 assert.equal(row.probeResults.hidden,true);
 items[2].input.value="udp://192.0.2.20:8448";
 let removed=false;
 items[0].line.remove=()=>{removed=true};
 items[0].remove.listeners.click();
 assert.ok(removed);
 assert.equal(items.length,2);
 await row.probeButton.listeners.click();
 assert.deepEqual(calls,[["vpn-mesh-probe",["tcp://192.0.2.20:8447","udp://192.0.2.20:8448"]]]);
 for(let i=0;i<6;i++)add.listeners.click();
 assert.equal(add.disabled,true);
 items[0].input.listeners.paste({preventDefault(){},clipboardData:{getData:()=>"a,b"}});
 assert.equal(items.length,8);
 assert.equal(items[0].input.value,"tcp://192.0.2.20:8447");
 assert.ok(items.every(x=>x.input.required));
});

test("mesh endpoint probe uses member drafts and certificates without saving and translates results",async()=>{
 const {context,row}=await meshProbeEditorPage();
 const edits=vm.runInContext('JSON.stringify(configEdits())',context),calls=[];
 context.api=async(path,options)=>{calls.push([path,JSON.parse(options.body)]);return {results:[{endpoint:"quic://192.0.2.20:8447",transport:"quic",stage:"quic",ok:true,elapsed_ms:12,vpn_ip:"10.89.2.1",node_network:"10.89.2.0/24",vpn_network:"10.89.0.0/16"},{endpoint:"tcp://192.0.2.20:8447",transport:"tcp",stage:"tls",ok:false,elapsed_ms:3,error:"certificate mismatch"}]}};
 await row.probeButton.listeners.click();
 assert.equal(calls.length,1);assert.equal(calls[0][0],"vpn-mesh-probe");
 assert.deepEqual(calls[0][1],{id:"server-b",endpoints:["quic://192.0.2.20:8447","tcp://192.0.2.20:8447"],fields:{"vpn-network":"10.89.0.0/16","vpn-mesh-network":"10.89.1.0/24","vpn-mesh-ca":"draft-ca.pem","vpn-mesh-cert":"draft-cert.pem","vpn-mesh-key":"draft-key.pem"}});
 assert.equal(row.probeResults.children[0].children.length,2);
 assert.match(row.probeResults.children[0].children[0].textContent,/可达.*12 ms/);
 assert.match(row.probeResults.children[0].children[1].textContent,/探测未通过.*certificate mismatch/);
 const addresses=row.probeResults.children[0].children[0].children[0];
 assert.equal(addresses.children[1].textContent,"10.89.2.1");
 assert.equal(addresses.children[3].textContent,"10.89.2.0/24");
 assert.equal(addresses.children[5].textContent,"10.89.0.0/16");
 assert.equal(row.probeButton.disabled,false);
 vm.runInContext('sgateI18n.setLanguage("en")',context);
 assert.equal(row.probeResults.children[0].children.length,2);
 assert.match(row.probeResults.children[0].children[0].textContent,/Reachable/);
 assert.equal(addresses.children[0].textContent,"Node VPN IP");
 assert.equal(addresses.children[1].textContent,"10.89.2.1");
 assert.match(row.probeResults.children[1].textContent,/WebSocket/);
 assert.equal(vm.runInContext('JSON.stringify(configEdits())',context),edits);
});

test("mesh endpoint probe discards results after editing or closing and handles request failures",async()=>{
 const {context,row,elements}=await meshProbeEditorPage();
 let finish;context.api=()=>new Promise(resolve=>{finish=resolve});
 const pending=row.probeButton.listeners.click();assert.equal(row.probeButton.disabled,true);
 row.inputs.id.value="server-c";row.inputs.id.listeners.input();assert.equal(row.probeResults.hidden,true);
 finish({results:[{endpoint:"old",ok:true,stage:"quic",elapsed_ms:1}]});await pending;
 assert.equal(row.probeResults.hidden,true);assert.equal(row.probeButton.disabled,false);
 context.api=async()=>{throw new Error("probe service unavailable")};
 await row.probeButton.listeners.click();assert.match(row.probeResults.children[0].textContent,/probe service unavailable/);
 context.api=()=>new Promise(resolve=>{finish=resolve});
 const closing=row.probeButton.listeners.click();elements.get("vpn-managed-file-close").listeners.click();
 finish({results:[{endpoint:"old",ok:true,stage:"quic",elapsed_ms:1}]});await closing;
 assert.equal(vm.runInContext('vpnManagedEditor',context),null);
});

test("mesh probe keeps missing or rejected peer addresses out of the result display",async()=>{
 const {context,row}=await meshProbeEditorPage();
 context.api=async()=>({results:[
  {endpoint:"quic://192.0.2.20:8447",ok:true,stage:"quic",elapsed_ms:4,info_error:"对端未提供地址信息，可能需要升级服务端。"},
  {endpoint:"tcp://192.0.2.20:8447",ok:false,stage:"tls",elapsed_ms:2,error:"certificate mismatch",vpn_ip:"untrusted-value",node_network:"untrusted",vpn_network:"untrusted"}
 ]});
 await row.probeButton.listeners.click();
 const items=row.probeResults.children[0].children;
 assert.match(items[0].children[0].textContent,/未提供地址信息/);
 assert.equal(items[1].children.length,0);
 assert.doesNotMatch(items.map(item=>item.textContent).join(" "),/untrusted/);
});

test("mesh files are managed once inside their respective cards",async()=>{
 const {context}=await page();
 vm.runInContext('renderConfigFields(["vpn-mesh-access-file","vpn-mesh-members-file"].map(key=>({key,value:"",group:"独立 VPN"})),{},"server")',context);
 const entries=vm.runInContext("configInputs",context),group=entries[0].groups.at(-1);
 const guide=group.children.find(child=>child.className==="mesh-connection-guide");
 const cards=guide.children.find(child=>child.className==="mesh-connection-cards").children;
 assert.equal(cards.length,2);
 for(const [i,entry] of entries.entries()){
   assert.ok(!group.children.includes(entry.row));
   assert.ok(cards[i].children.includes(entry.row));
   assert.equal(cards[i].children[0].textContent,["1. 允许对端接入","2. 主动连接"][i]);
 }
});

test("inbound mesh grants generate independent keys, retain secrets and permit revoking all", async () => {
 const {context,elements}=await page();context.crypto=require("node:crypto").webcrypto;
 vm.runInContext('renderConfigFields([{key:"vpn-mesh-access-file",value:"access.json",group:"独立 VPN"}],{},"server")',context);
 const dialog=vm.runInContext('$("vpn-managed-file")',context);dialog.showModal=()=>{};dialog.close=()=>dialog.listeners.close();
 let saved;context.api=async(_,options)=>{if(!options)return {path:"access.json",revision:"v1",access:[{id:"node-b",ip:"192.0.2.20",relay:true,has_key:true}]};saved=JSON.parse(options.body);return {path:"access.json",revision:"v2"}};
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 let model=vm.runInContext('vpnManagedEditor',context),row=model.rows[0];assert.equal(row.inputs.key.value,"");assert.equal(row.inputs.key.type,"password");
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.deepEqual(saved.access,[{id:"node-b",ip:"192.0.2.20",relay:true,key:"",keep_key:true}]);assert.equal(row.inputs.key.value,"");
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);model=vm.runInContext('vpnManagedEditor',context);row=model.rows[0];
 const actions=row.element.children.find(field=>field.children?.some(child=>child.className==="mesh-key-actions")).children.find(child=>child.className==="mesh-key-actions");
 actions.children[1].listeners.click();const first=row.inputs.key.value;assert.match(first,/^[a-f0-9]{64}$/);actions.children[1].listeners.click();assert.notEqual(row.inputs.key.value,first);
 model.busy=true;const last=row.inputs.key.value;actions.children[1].listeners.click();assert.equal(row.inputs.key.value,last);model.busy=false;
 row.element.remove=()=>{};row.removeButton.listeners.click();await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});assert.deepEqual(saved.access,[]);
});

test("wizard Tab accepts concrete examples as drafts without blocking navigation or saving", async () => {
 const {context,elements,calls}=await optionalServerWizardPage();
 context.examples={"vpn-mesh-node-id":"server-a","vpn-mesh-network":"10.77.0.64/26","vpn-mesh-ip":"10.77.0.65","vpn-mesh-udp-listen":"0.0.0.0:8448","vpn-mesh-tcp-listen":"0.0.0.0:8447"};
 vm.runInContext('for(const [key,example] of Object.entries(examples)){let field=options.find(f=>f.key===key);if(!field){field={key,value:"",group:"独立 VPN"};options.push(field)}field.example=example}renderConfigFields(options,{},"server")',context);
 await vm.runInContext('openVPNWizard();',context);
 vm.runInContext('showVPNWizardStep(2);vpnWizard.optional[2].value="configure";vpnWizard.optional[2].listeners.change()',context);
 for(const [key,value] of Object.entries(context.examples)){
  const input=vm.runInContext(`vpnWizard.fields.get(${JSON.stringify(key)}).input`,context);
  assert.equal(input.value,"");elements.get("vpn-wizard-result").hidden=false;
  let prevented=false, inputEvents=0;const dispatch=input.dispatchEvent.bind(input);input.dispatchEvent=event=>{if(event.type==="input")inputEvents++;return dispatch(event)};
  input.listeners.keydown({key:"Tab",preventDefault(){prevented=true}});
  assert.equal(input.value,value,key);assert.equal(prevented,false,"Tab must keep its normal focus movement");
  assert.equal(inputEvents,1,"accepted examples emit the same input event as typing");
 }
 const edits=JSON.parse(vm.runInContext('JSON.stringify(vpnWizardEdits())',context));
 for(const [key,value] of Object.entries(context.examples))assert.equal(edits[key],value);
 assert.equal(calls.some(([path])=>path==="config"),false,"Tab must never auto-save or apply");
 const input=vm.runInContext('vpnWizard.fields.get("vpn-mesh-node-id").input',context);
 input.value="custom-node";input.listeners.keydown({key:"Tab"});assert.equal(input.value,"custom-node");
 input.value="";
 for(const event of [{key:"Enter"},{key:"Tab",shiftKey:true},{key:"Tab",ctrlKey:true},{key:"Tab",altKey:true},{key:"Tab",metaKey:true},{key:"Tab",isComposing:true},{key:"Tab",defaultPrevented:true}]){input.listeners.keydown(event);assert.equal(input.value,"")}
 input.disabled=true;input.listeners.keydown({key:"Tab"});assert.equal(input.value,"");input.disabled=false;
 input.readOnly=true;input.listeners.keydown({key:"Tab"});assert.equal(input.value,"");input.readOnly=false;
 input.type="password";input.listeners.keydown({key:"Tab"});assert.equal(input.value,"");
});

test("mesh endpoint Tab accepts its example, invalidates probes and only saves on explicit submit",async()=>{
 const {context,row,elements}=await meshProbeEditorPage();
 const model=vm.runInContext('vpnManagedEditor',context),input=row.endpointItems[0].input;
 let saved;context.api=async(path,options)=>{saved=[path,JSON.parse(options.body)];return {path:"members.json",revision:"r2"}};
 input.value="";row.probeResults.hidden=false;const generation=row.probeGeneration||0;
 let prevented=false;input.listeners.keydown({key:"Tab",preventDefault(){prevented=true}});
 assert.equal(input.value,"quic://192.0.2.10:8447");
 assert.equal(prevented,false);assert.equal(row.probeResults.hidden,true);assert.equal(row.probeGeneration,generation+1);
 assert.equal(saved,undefined,"Tab does not probe or save");
 input.value="quic://198.51.100.10:9447";input.listeners.keydown({key:"Tab"});assert.equal(input.value,"quic://198.51.100.10:9447");
 input.value="";input.listeners.keydown({key:"Tab",shiftKey:true});assert.equal(input.value,"");
 model.busy=true;input.listeners.keydown({key:"Tab"});assert.equal(input.value,"");model.busy=false;
 assert.equal(row.inputs.key.listeners.keydown,undefined,"retained KEY hints must not become credentials");
 input.listeners.keydown({key:"Tab"});
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.equal(saved[0],"vpn-server-files");assert.deepEqual(saved[1].members[0].endpoints,["quic://192.0.2.10:8447","tcp://192.0.2.20:8447"]);
});

for(const field of ["vpn-mesh-access-file","vpn-mesh-members-file"]) test(`${field} explicitly reveals saved KEY and clears it on close`,async()=>{
 const {context,elements}=await page();context.field=field;
 vm.runInContext('renderConfigFields([{key:field,value:"saved.json",group:"独立 VPN"}],{},"server")',context);
 const dialog=elements.get("vpn-managed-file");dialog.showModal=()=>{};dialog.close=()=>dialog.listeners.close();
 const key="a1".repeat(32),calls=[];let resolveReveal;
 context.api=async(path,options)=>{
  calls.push([path,options]);
  const data={path:"saved.json",revision:"v1",access:[{id:"node-b",ip:"192.0.2.20",has_key:true}],members:[{id:"node-b",endpoints:["tcp://192.0.2.20:8447"]}],member_keys:{"node-b":true}};
  if(path.includes("reveal_key="))return new Promise(resolve=>{resolveReveal=()=>resolve({...data,access:data.access.map(row=>({...row,key})),members:data.members.map(row=>({...row,key}))})});
  return data;
 };
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 let row=vm.runInContext('vpnManagedEditor.rows[0]',context);
 const show=()=>row.element.children.find(child=>child.children?.some(item=>item.className==="mesh-key-actions")).children.find(item=>item.className==="mesh-key-actions").children[0];
 assert.equal(row.inputs.key.value,"");assert.equal(calls.length,1);
 const pending=show().listeners.click();assert.equal(show().disabled,true);resolveReveal();await pending;
 assert.match(calls[1][0],/path=saved.json&revision=v1&reveal_key=node-b/);
 assert.equal(row.inputs.key.value,key);assert.equal(row.inputs.key.type,"text");
 await show().listeners.click();assert.equal(row.inputs.key.type,"password");assert.equal(calls.length,2);
 dialog.close();assert.equal(row.inputs.key.value,"");
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);row=vm.runInContext('vpnManagedEditor.rows[0]',context);
 const late=show().listeners.click();dialog.close();resolveReveal();await late;
 assert.equal(row.inputs.key.value,"","late response must not refill closed editor");
});


test("mesh address conflicts show both ranges and locate the related draft parameter",async()=>{
 const {context,row,elements}=await meshProbeEditorPage();
 context.api=async()=>({results:[{endpoint:"tcp://192.0.2.20:8447",ok:false,stage:"config",elapsed_ms:3,address_check:"failed",error:"外层端点和接入授权可用，但组网地址配置存在冲突。",vpn_ip:"10.89.1.2",node_network:"10.89.1.0/25",vpn_network:"10.89.0.0/17",local_vpn_network:"10.89.0.0/16",local_node_network:"10.89.1.0/24",field_errors:{"vpn-network":"双方 vpn-network 不一致；请统一本节点与对端的整体 VPN 网段。","vpn-mesh-network":"双方节点网段重叠；请为各节点配置互不重叠的 vpn-mesh-network。"}}]});
 await row.probeButton.listeners.click();
 const item=row.probeResults.children[0].children[0];assert.equal(item.className,"bad");assert.match(item.textContent,/探测未通过.*CONFIG/);
 const addresses=item.children[0];assert.equal(addresses.children[7].textContent,"10.89.0.0/16");assert.equal(addresses.children[9].textContent,"10.89.1.0/24");
 assert.match(item.children[1].children[0].textContent,/vpn-network.*不一致/);assert.match(item.children[2].children[0].textContent,/vpn-mesh-network.*重叠/);
 vm.runInContext('sgateI18n.setLanguage("en")',context);
 assert.doesNotMatch(item.children[1].children[0].textContent,/\p{Script=Han}/u);assert.match(item.children[2].children[0].textContent,/overlap/);
 const entry=vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-network")',context);entry.groups.forEach(group=>group.open=false);
 item.children[2].children[1].listeners.click();
 assert.equal(vm.runInContext('vpnManagedEditor',context),null);assert.equal(entry.input.focused,true);assert.ok(entry.groups.every(group=>group.open));assert.match(entry.error.textContent,/overlap/);
});

test("mesh probe invalid local fields can be located and edited drafts invalidate old results",async()=>{
 const {context,row}=await meshProbeEditorPage();
 const failure=new Error("bad local network");failure.fieldErrors={"vpn-network":"本节点 vpn-network 必须是规范的 IPv4 网段，前缀长度为 16～30。"};
 context.api=async()=>{throw failure};await row.probeButton.listeners.click();assert.match(row.probeResults.children[1].children[1].textContent,/定位参数.*vpn-network/);
 let finish;context.api=()=>new Promise(resolve=>{finish=resolve});const pending=row.probeButton.listeners.click();
 vm.runInContext('configInputs.find(e=>e.key==="vpn-network").input.value="10.90.0.0/16";invalidateVPNProbe()',context);
 finish({results:[{endpoint:"old",ok:true,stage:"tls",elapsed_ms:1,address_check:"passed"}]});await pending;
 assert.equal(row.probeResults.hidden,true);
});


test("managed file editor blocks implicit saves but permits explicit Save with unchanged relay",async()=>{
 const {context,elements,row}=await meshProbeEditorPage();
 const form=elements.get("vpn-managed-file-form"),save=elements.get("vpn-managed-file-save");
 let prevented=false;form.listeners.keydown({key:"Enter",target:{tagName:"INPUT"},preventDefault(){prevented=true}});assert.equal(prevented,true);
 for(const event of [{key:"Enter",target:{tagName:"BUTTON"}},{key:"Enter",isComposing:true,target:{tagName:"INPUT"}},{key:"Tab",target:{tagName:"INPUT"}}]){
  let blocked=false;form.listeners.keydown({...event,preventDefault(){blocked=true}});assert.equal(blocked,false);
 }
 const calls=[];context.api=async(path,options)=>{calls.push([path,JSON.parse(options.body)]);return {path:"members.json",revision:"v2"}};
 await form.listeners.submit({preventDefault(){},submitter:null});
 await form.listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-add")});
 assert.equal(calls.length,0,"no writes without an explicit Save submitter");
 assert.equal(row.inputs.relay.checked,false);
 await form.listeners.submit({preventDefault(){},submitter:save});
 assert.equal(calls.length,1);assert.equal(calls[0][0],"vpn-server-files");assert.equal(calls[0][1].members[0].relay,false,"Save must not turn a disabled relay on");
});

test("mesh chart and table separate link traffic, avoid relay duplication and gap on reconnect", async () => {
 const {context,elements}=await page();context.drawChart=()=>{};
 context.before={time_ms:1000,tx_bytes:0,rx_bytes:0,health:{vpn:{enabled:true,role:"server",generation:"vpn-1",stats:{overlay_tx_ip_bytes:1000,overlay_rx_ip_bytes:2000},mesh_nodes:[
  {id:"a",self:true,online:true},
  {id:"c",online:true,hops:1,transport:"quic",traffic:{generation:1,tx_ip_bytes:1000,rx_ip_bytes:2000}},
  {id:"b",online:true,hops:2,next_hop:"c"}
 ]}}};
 context.after=JSON.parse(JSON.stringify(context.before));context.after.time_ms=3000;
 context.after.health.vpn.stats.overlay_tx_ip_bytes+=400;context.after.health.vpn.stats.overlay_rx_ip_bytes+=600;
 context.after.health.vpn.mesh_nodes[1].traffic.tx_ip_bytes+=400;context.after.health.vpn.mesh_nodes[1].traffic.rx_ip_bytes+=600;
 vm.runInContext('previous=after; $("traffic-source").value="mesh"; points=[trafficRates(after,before)]; points[0].byMeshNode=meshTrafficRates(after,before); renderTrafficPeers(after); renderMeshTraffic(after,points[0])',context);
 assert.equal(elements.get("traffic-mesh-node").hidden,false);
 assert.equal(elements.get("traffic-vpn-ip").hidden,true);
 assert.equal(elements.get("traffic-metric").hidden,true);
 assert.equal(elements.get("traffic-mesh-node").children.length,3);
 assert.equal(vm.runInContext('chartSamples()[0].meshTX',context),200);
 assert.equal(vm.runInContext('chartSamples()[0].meshRX',context),300);
 assert.equal(vm.runInContext('points[0].totalTX',context),200);
 assert.equal(vm.runInContext('trafficTotals(after).tx',context),1400);
 assert.equal(vm.runInContext('chartMetric().keys.join(",")',context),"meshTX,meshRX");
 elements.get("traffic-mesh-node").value="c";
 assert.equal(vm.runInContext('chartSamples()[0].meshTX',context),200);
 elements.get("traffic-mesh-node").value="b";
 assert.equal(vm.runInContext('chartSamples()[0].meshTX',context),undefined);
 vm.runInContext('renderTrafficScope()',context);
 assert.match(elements.get("traffic-ip-summary").textContent,/下一跳.*c/);
 const table=elements.get("vpn-mesh-traffic").children.find(c=>c.children[0]?.children[0]?.children.length===6);
 assert.ok(table);assert.equal(table.children[1].children.length,2);
 assert.equal(table.children[1].children[1].children[2].textContent,"—");
 elements.get("traffic-mesh-node").value="c";
 context.after.health.vpn.mesh_nodes[1].traffic.generation=2;
 vm.runInContext('points[0].byMeshNode=meshTrafficRates(after,before)',context);
 assert.equal(vm.runInContext('chartSamples()[0].meshTX',context),undefined);
 context.after.health.vpn.mesh_nodes[1].traffic.generation=1;
 context.after.health.vpn.mesh_nodes[1].traffic.tx_ip_bytes=1;
 vm.runInContext('points[0].byMeshNode=meshTrafficRates(after,before)',context);
 assert.equal(vm.runInContext('chartSamples()[0].meshTX',context),null);
 context.after.health.vpn.generation="vpn-2";
 assert.equal(vm.runInContext('trafficRates(after,before).meshTX',context),null);
 vm.runInContext('$("traffic-source").value="vpn"; renderTrafficScope()',context);
 assert.equal(elements.get("traffic-metric").hidden,false);
 assert.equal(elements.get("traffic-mesh-node").hidden,true);
});

test("simple mesh plans respect /16 boundaries and recommend numbers excluding overlapping known owners", async()=>{
 const {context}=await page();
 assert.equal(vm.runInContext('meshAddressPlan("10.77.0.0/16",1).network',context),"10.77.1.0/24");
 assert.equal(vm.runInContext('meshAddressPlan("10.77.0.0/16",2).ip',context),"10.77.2.1");
 assert.equal(vm.runInContext('meshAddressPlan("10.77.0.0/16",254).clients',context),"10.77.254.2 – 10.77.254.254");
 for(const value of [0,255,-1,1.5,"1e1","01",""]){context.n=value;assert.ok(vm.runInContext('meshAddressPlan("10.77.0.0/16",n).error',context))}
 for(const prefix of ["10.77.0.0/24","10.77.1.0/16","10.077.0.0/16","2001:db8::/16",""]){context.prefix=prefix;assert.ok(vm.runInContext('meshAddressPlan(prefix,1).error',context))}
 context.known=[{id:"self",self:true,pool:"10.77.3.0/24"},{id:"old-node",pool:"10.77.1.64/26",ip:"10.77.1.65"},{id:"offline",online:false,pool:"10.77.2.0/24",ip:"10.77.2.1"}];
 assert.equal(vm.runInContext('meshRecommendedNumber("10.77.0.0/16",known)',context),3);
 assert.match(vm.runInContext('meshAddressPlan("10.77.0.0/16",1,known).error',context),/old-node/);
 assert.equal(vm.runInContext('meshRecommendedNumber("10.77.0.0/24",known)',context),null);
 assert.equal(vm.runInContext('meshRecommendedNumber("10.77.0.0/16",[{id:"all",pool:"10.77.0.0/16"}])',context),null);
 assert.equal(vm.runInContext('meshAddressConflicts("10.77.3.0/24","10.77.3.1",[{id:"ip-only",ip:"10.77.3.20"}]).length',context),1);
});

test("mesh planner preserves existing manual addresses, recommends without editing and fills only explicit drafts",async()=>{
 const {context}=await page();
 context.planFields=[
 {key:"vpn-network",value:"10.77.0.0/16",group:"独立 VPN"},
 {key:"vpn-mesh-network",value:"10.77.0.64/26",group:"独立 VPN"},
 {key:"vpn-mesh-ip",value:"10.77.0.65",group:"独立 VPN"}];
 vm.runInContext('renderConfigFields(planFields,{},"server"); planner=configInputs[1].groups.at(-1).children.at(-1); mode=plannerControl("config-mesh-address-mode"); simple=plannerControl("config-mesh-address-simple"); number=plannerControl("config-mesh-node-number"); recommend=plannerControl("config-mesh-address-recommend"); fill=plannerControl("config-mesh-address-fill")',context);
 assert.equal(vm.runInContext('mode.value',context),"manual");
 assert.equal(vm.runInContext('Object.keys(configEdits()).length',context),0);
 vm.runInContext('mode.value="simple";mode.listeners.change();recommend.listeners.click()',context);
 assert.equal(vm.runInContext('number.value',context),"1");
 assert.equal(vm.runInContext('Object.keys(configEdits()).length',context),0);
 vm.runInContext('number.value="2";fill.listeners.click()',context);
 assert.equal(vm.runInContext('configEdits()["vpn-mesh-network"]',context),"10.77.2.0/24");
 assert.equal(vm.runInContext('configEdits()["vpn-mesh-ip"]',context),"10.77.2.1");
 assert.equal(vm.runInContext('configInputs[0].input.value',context),"10.77.0.0/16");
 assert.equal(vm.runInContext('configInputs[1].original',context),"10.77.0.64/26");
 vm.runInContext('previous={health:{vpn:{mesh_nodes:[{id:"new-owner",pool:"10.77.3.0/24"}]}}};number.value="3";fill.listeners.click()',context);
 assert.equal(vm.runInContext('configInputs[1].input.value',context),"10.77.2.0/24");
 vm.runInContext('configInputs[1].input.disabled=true;number.value="4";fill.listeners.click()',context);
 assert.equal(vm.runInContext('configInputs[1].input.value',context),"10.77.2.0/24");
});

test("known mesh conflicts are located during full validation without blocking independent field saves",async()=>{
 const {context}=await page();
 context.values={"vpn-mesh-enabled":"true","vpn-mesh-node-id":"a","vpn-mesh-network":"10.77.2.0/24","vpn-mesh-ip":"10.77.2.1"};
 vm.runInContext('previous={health:{vpn:{mesh_nodes:[{id:"b",pool:"10.77.2.64/26",ip:"10.77.2.65"}]}}}',context);
 assert.match(vm.runInContext('configRelationErrors(values).get("vpn-mesh-network")',context),/b/);
 assert.match(vm.runInContext('configRelationErrors(values).get("vpn-mesh-ip")',context),/b/);
 context.values["vpn-mesh-enabled"]="false";
 assert.equal(vm.runInContext('configRelationErrors(values).size',context),0);
});

test("server wizard address planner keeps existing values and can skip filled address drafts",async()=>{
 const {context,calls}=await optionalServerWizardPage();
 context.options.push(...[
  {key:"vpn-network",value:"10.77.0.0/16"},
  {key:"vpn-mesh-network",value:"10.77.0.64/26"},
  {key:"vpn-mesh-ip",value:"10.77.0.65"}
 ].map(field=>({...field,group:"独立 VPN"})));
 vm.runInContext('renderConfigFields(options,{},"server")',context);
 await vm.runInContext('openVPNWizard()',context);
 vm.runInContext('planner=vpnWizard.optional[2].fields.children.at(-1);mode=plannerControl("wizard-mesh-address-mode");simple=plannerControl("wizard-mesh-address-simple");number=plannerControl("wizard-mesh-node-number");fill=plannerControl("wizard-mesh-address-fill")',context);
 assert.equal(vm.runInContext('mode.value',context),"manual");
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-network").input.value',context),"10.77.0.64/26");
 vm.runInContext('mode.value="simple";mode.listeners.change();number.value="8";fill.listeners.click()',context);
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-ip").input.value',context),"10.77.8.1");
 assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-ip").input.value',context),"10.77.0.65");
 assert.equal(vm.runInContext('vpnWizardEdits()["vpn-mesh-network"]',context),undefined);
 vm.runInContext('vpnWizard.optional[2].value="configure"',context);
 assert.equal(vm.runInContext('vpnWizardEdits()["vpn-mesh-network"]',context),"10.77.8.0/24");
 assert.equal(calls.filter(([path])=>path==="config").length,0);
});

test("planner does not expand an existing /24 or override a command-line overall network",async()=>{
 const {context}=await page();
 context.options=[{key:"vpn-network",value:"10.77.0.0/24"},{key:"vpn-mesh-network",value:"10.77.0.64/26"},{key:"vpn-mesh-ip",value:"10.77.0.65"}].map(f=>({...f,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(options,{},"server");planner=configInputs[1].groups.at(-1).children.at(-1);mode=plannerControl("config-mesh-address-mode");simple=plannerControl("config-mesh-address-simple");mode.value="simple";mode.listeners.change();plannerControl("config-mesh-address-recommend").listeners.click();plannerControl("config-mesh-address-fill").listeners.click()',context);
 assert.equal(vm.runInContext('Object.keys(configEdits()).length',context),0);
 assert.match(vm.runInContext('plannerControl("config-mesh-address-status").textContent',context),/\/16/);
 vm.runInContext('options[0].value="10.77.0.0/16";renderConfigFields(options,{cli_overrides:["vpn-network"]},"server");planner=configInputs[1].groups.at(-1).children.at(-1);mode=plannerControl("config-mesh-address-mode");simple=plannerControl("config-mesh-address-simple");mode.value="simple";mode.listeners.change();plannerControl("config-mesh-address-fill").listeners.click()',context);
 assert.equal(vm.runInContext('Object.keys(configEdits()).length',context),0);
 assert.equal(vm.runInContext('plannerControl("config-mesh-address-fill").disabled',context),true);
 assert.match(vm.runInContext('plannerControl("config-mesh-address-status").textContent',context),/命令行/);
});


test("wizard Next fills the simple preview before final validation without saving configuration",async()=>{
 const {context,calls}=await optionalServerWizardPage();
 context.options.push(...[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:""},{key:"vpn-mesh-ip",value:""}].map(f=>({...f,group:"独立 VPN"})));
 vm.runInContext('renderConfigFields(options,{},"server")',context);
 await vm.runInContext('openVPNWizard()',context);
 vm.runInContext('vpnWizard.optional[2].value="configure";plannerControl("wizard-mesh-node-number").value="3";showVPNWizardStep(2)',context);
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-network").input.value',context),"");
 await vm.runInContext('nextVPNWizardStep()',context);
 assert.equal(vm.runInContext('vpnWizard.step',context),3);
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-network").input.value',context),"10.77.3.0/24");
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-ip").input.value',context),"10.77.3.1");
 await vm.runInContext('nextVPNWizardStep()',context);
 const body=calls.filter(([path])=>path==="vpn-server-validate").at(-1)[1];
 assert.equal(body.fields["vpn-mesh-network"],"10.77.3.0/24");
 assert.equal(body.fields["vpn-mesh-ip"],"10.77.3.1");
 assert.equal(vm.runInContext('vpnWizard.step',context),4);
 assert.equal(calls.filter(([path])=>path==="config").length,0);
 assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-network").input.value',context),"");
});

test("wizard Next rejects invalid or conflicting previews locally and skip leaves saved addresses untouched",async()=>{
 const {context,calls,elements}=await optionalServerWizardPage();
 context.options.push(...[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24"},{key:"vpn-mesh-ip",value:"10.77.1.1"}].map(f=>({...f,group:"独立 VPN"})));
 vm.runInContext('renderConfigFields(options,{},"server")',context);
 await vm.runInContext('openVPNWizard()',context);
 vm.runInContext('vpnWizard.optional[2].value="configure";mode=plannerControl("wizard-mesh-address-mode");mode.value="simple";mode.listeners.change();showVPNWizardStep(2)',context);
 for (const number of ["0","3"]) {
  context.numberValue=number;
  vm.runInContext('previous={health:{vpn:{mesh_nodes:[{id:"occupied",pool:"10.77.3.0/24"}]}}};plannerControl("wizard-mesh-node-number").value=numberValue',context);
  await vm.runInContext('nextVPNWizardStep()',context);
  assert.equal(vm.runInContext('vpnWizard.step',context),2);
  assert.equal(vm.runInContext('mode.value',context),"simple");
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-network").input.value',context),"10.77.1.0/24");
 }
 await elements.get('vpn-wizard-skip').listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),3);
 assert.equal(vm.runInContext('vpnWizardEdits()["vpn-mesh-network"]',context),undefined);
 assert.equal(calls.filter(([path])=>path==="config").length,0);
});

test("wizard manual address fields edit the real draft and errors reveal them after simple mode", async()=>{
 const {context,calls}=await optionalServerWizardPage();
 context.options.push(...[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.0.64/26"},{key:"vpn-mesh-ip",value:"10.77.0.65"}].map(f=>({...f,group:"独立 VPN"})));
 vm.runInContext('renderConfigFields(options,{},"server")',context);
 await vm.runInContext('openVPNWizard()',context);
 vm.runInContext('mode=plannerControl("wizard-mesh-address-mode");manual=plannerControl("wizard-mesh-address-manual");vpnWizard.optional[2].value="configure"',context);
 assert.equal(vm.runInContext('manual.hidden',context),false);
 assert.equal(vm.runInContext('manual.children[0]===vpnWizard.fields.get("vpn-mesh-network").row',context),true);
 vm.runInContext('vpnWizard.fields.get("vpn-mesh-network").input.value="10.77.4.64/26";vpnWizard.fields.get("vpn-mesh-network").input.dispatchEvent(new Event("input"));vpnWizard.fields.get("vpn-mesh-ip").input.value="10.77.4.65";mode.value="simple";mode.listeners.change();mode.value="manual";mode.listeners.change()',context);
 assert.equal(vm.runInContext('vpnWizardEdits()["vpn-mesh-network"]',context),"10.77.4.64/26");
 assert.equal(vm.runInContext('vpnWizardEdits()["vpn-mesh-ip"]',context),"10.77.4.65");
 assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-network").input.value',context),"10.77.0.64/26");
 vm.runInContext('mode.value="simple";mode.listeners.change();showVPNWizardFieldErrors({fieldErrors:{"vpn-mesh-ip":"地址冲突"}})',context);
 assert.equal(vm.runInContext('mode.value',context),"manual");
 assert.equal(vm.runInContext('manual.hidden',context),false);
 assert.equal(vm.runInContext('plannerControl("wizard-mesh-address-fill").hidden',context),true);
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-mesh-ip").input.focused',context),true);
 assert.equal(calls.filter(([path])=>path==="config").length,0);
});


test("outbound peers require endpoints and preserve the receiver key on reopen",async()=>{
 const {context,elements}=await page();
 vm.runInContext('renderConfigFields([{key:"vpn-mesh-members-file",value:"members.json",group:"独立 VPN"}],{},"server")',context);
 const dialog=vm.runInContext('$("vpn-managed-file")',context);dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false;dialog.listeners.close()};
 let saved,probes=0;context.api=async(path,options)=>{
  if(path.startsWith("vpn-server-files?")&&!options)return {path:"members.json",revision:"v1",members:[{id:"server-a",endpoints:["tcp://192.0.2.10:8447"]}],member_keys:{"server-a":true}};
  if(path==="vpn-mesh-probe"){probes++;return {results:[]}};
  saved=JSON.parse(options.body);return {path:"members.json",revision:"v2"};
 };
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 const row=vm.runInContext('vpnManagedEditor.rows[0]',context);
 assert.equal(row.inputs.connect,undefined);assert.equal(row.endpointItems[0].input.required,true);
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.deepEqual(saved.members,[{id:"server-a",endpoints:["tcp://192.0.2.10:8447"],relay:false,key:"",keep_key:true}]);
});

test("mesh address save commits the preview atomically and preserves unrelated invalid drafts",async()=>{
 const {context}=await page();
 context.fields=[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24"},{key:"vpn-mesh-ip",value:"10.77.1.1"},{key:"vpn-listen",value:"0.0.0.0:8444",validation:{type:"address"}}].map(f=>({...f,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(fields,{},"server");mode=plannerControl("config-mesh-address-mode");number=plannerControl("config-mesh-node-number");save=plannerControl("config-mesh-address-save");state=plannerControl("config-mesh-address-save-status")',context);
 let body;context.api=async(path,options)=>{assert.equal(path,"config");body=JSON.parse(options.body);return {revision:"node-address-saved",requires_restart:true}};
 assert.equal(vm.runInContext('save.disabled',context),true);
 vm.runInContext('configInputs[3].input.value="bad-address";configInputs[3].input.dispatchEvent(new Event("input"));mode.value="simple";mode.listeners.change();number.value="2";number.listeners.input()',context);
 assert.equal(vm.runInContext('configInputs[1].input.value',context),"10.77.1.0/24");
 assert.equal(vm.runInContext('save.disabled',context),false);
 assert.match(vm.runInContext('state.textContent',context),/预览尚未填入/);
 await vm.runInContext('save.listeners.click()',context);
 assert.deepEqual(body.fields,{"vpn-mesh-network":"10.77.2.0/24","vpn-mesh-ip":"10.77.2.1"});
 assert.equal(body.apply,false);
 assert.equal(vm.runInContext('configInputs[1].original',context),"10.77.2.0/24");
 assert.equal(vm.runInContext('configInputs[2].original',context),"10.77.2.1");
 assert.equal(vm.runInContext('configEdits()["vpn-listen"]',context),"bad-address");
 assert.equal(vm.runInContext('save.disabled',context),true);
 assert.match(vm.runInContext('state.textContent',context),/当前已保存地址.*10\.77\.2\.0\/24.*10\.77\.2\.1/);
});

test("mesh address drafts sync back to node number and failed or conflicting saves retain drafts",async()=>{
 const {context}=await page();
 context.fields=[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24"},{key:"vpn-mesh-ip",value:"10.77.1.1"}].map(f=>({...f,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(fields,{},"server");mode=plannerControl("config-mesh-address-mode");number=plannerControl("config-mesh-node-number");save=plannerControl("config-mesh-address-save");state=plannerControl("config-mesh-address-save-status");configInputs[1].input.value="10.77.4.0/24";configInputs[1].input.dispatchEvent(new Event("input"));configInputs[2].input.value="10.77.4.1";configInputs[2].input.dispatchEvent(new Event("input"))',context);
 assert.equal(vm.runInContext('number.value',context),"4");
 assert.match(vm.runInContext('state.textContent',context),/未保存.*10\.77\.4/);
 let puts=0;context.api=async()=>{puts++;throw new Error("simulated failure")};
 await vm.runInContext('save.listeners.click()',context);
 assert.equal(puts,1);
 assert.equal(vm.runInContext('configInputs[1].original',context),"10.77.1.0/24");
 assert.equal(vm.runInContext('configEdits()["vpn-mesh-ip"]',context),"10.77.4.1");
 assert.equal(vm.runInContext('save.disabled',context),false);
 vm.runInContext('previous={health:{vpn:{mesh_nodes:[{id:"occupied",pool:"10.77.4.0/24"}]}}}',context);
 await vm.runInContext('save.listeners.click()',context);
 assert.equal(puts,1);
 assert.match(vm.runInContext('plannerControl("config-mesh-address-status").textContent',context),/occupied/);
 vm.runInContext('setConfigBusy(true)',context);assert.equal(vm.runInContext('save.disabled',context),true);
 vm.runInContext('setConfigBusy(false)',context);assert.equal(vm.runInContext('save.disabled',context),false);
});

test("wizard keeps address saving at final confirmation",async()=>{
 const {context,calls}=await optionalServerWizardPage();
 context.options.push(...[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24"},{key:"vpn-mesh-ip",value:"10.77.1.1"}].map(f=>({...f,group:"独立 VPN"})));
 vm.runInContext('renderConfigFields(options,{},"server")',context);await vm.runInContext('openVPNWizard()',context);
 assert.equal(vm.runInContext('plannerControl("wizard-mesh-address-save").hidden',context),true);
 await vm.runInContext('plannerControl("wizard-mesh-address-save").listeners.click()',context);
 assert.equal(calls.filter(([path])=>path==="config").length,0);
});

test("parameter-page advanced mesh inputs share drafts and save a custom subnet and IP",async()=>{
 const {context}=await page();
 context.fields=[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24"},{key:"vpn-mesh-ip",value:"10.77.1.1"}].map(f=>({...f,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(fields,{},"server");mode=plannerControl("config-mesh-address-mode");manual=plannerControl("config-mesh-address-manual");manualNetwork=plannerControl("config-mesh-manual-network");manualIP=plannerControl("config-mesh-manual-ip")',context);
 assert.equal(vm.runInContext('mode.value',context),"manual");
 assert.equal(vm.runInContext('manual.hidden',context),false);
 assert.equal(vm.runInContext('manualNetwork.value',context),"10.77.1.0/24");
 assert.equal(vm.runInContext('manualIP.value',context),"10.77.1.1");
 let body;context.api=async(path,options)=>{body=JSON.parse(options.body);return {revision:"saved-manual",requires_restart:true}};
 vm.runInContext('manualNetwork.value="10.77.4.64/26";manualNetwork.listeners.input();manualIP.value="10.77.4.70";manualIP.listeners.input();mode.value="simple";mode.listeners.change();mode.value="manual";mode.listeners.change()',context);
 assert.equal(vm.runInContext('configEdits()["vpn-mesh-network"]',context),"10.77.4.64/26");
 assert.equal(vm.runInContext('configEdits()["vpn-mesh-ip"]',context),"10.77.4.70");
 assert.equal(vm.runInContext('manualIP.value',context),"10.77.4.70");
 assert.equal(body,undefined);
 await vm.runInContext('plannerControl("config-mesh-address-save").listeners.click()',context);
 assert.deepEqual(body.fields,{"vpn-mesh-network":"10.77.4.64/26","vpn-mesh-ip":"10.77.4.70"});assert.equal(body.apply,false);
 vm.runInContext('configInputs[2].input.value="";configInputs[2].input.dispatchEvent(new Event("input"))',context);
 assert.equal(vm.runInContext('manualIP.value',context),"");
 await vm.runInContext('plannerControl("config-mesh-address-save").listeners.click()',context);
 assert.equal(body.fields['vpn-mesh-ip'],"");
});

test("advanced mesh inputs mirror simple fills, disable while busy and never save on Enter",async()=>{
 const {context}=await page();
 context.fields=[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24",example:"10.77.0.64/26"},{key:"vpn-mesh-ip",value:"10.77.1.1",example:"10.77.0.65"}].map(f=>({...f,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(fields,{},"server");mode=plannerControl("config-mesh-address-mode");manualIP=plannerControl("config-mesh-manual-ip");mode.value="simple";mode.listeners.change();plannerControl("config-mesh-node-number").value="9";plannerControl("config-mesh-address-fill").listeners.click()',context);
 assert.equal(vm.runInContext('manualIP.value',context),"10.77.9.1");
 vm.runInContext('setConfigBusy(true)',context);assert.equal(vm.runInContext('manualIP.disabled',context),true);
 vm.runInContext('setConfigBusy(false)',context);
 assert.equal(vm.runInContext('manualIP.value',context),"10.77.9.1");
 context.enterPrevented=false;context.enterEvent={key:"Enter",preventDefault(){context.enterPrevented=true}};
 vm.runInContext('manualIP.listeners.keydown(enterEvent)',context);assert.equal(context.enterPrevented,true);
});

test("mesh addresses have one editor inside planner and errors reveal that editor",async()=>{
 const {context,elements}=await page();
 context.fields=[{key:"vpn-network",value:"10.77.0.0/16"},{key:"vpn-mesh-network",value:"10.77.1.0/24"},{key:"vpn-mesh-ip",value:"10.77.1.1"}].map(f=>({...f,group:"独立 VPN"}));
 vm.runInContext('renderConfigFields(fields,{},"server");mode=plannerControl("config-mesh-address-mode");mode.value="simple";mode.listeners.change()',context);
 const walk=e=>[e,...e.children.flatMap(walk)];
 const attached=walk(elements.get('config-fields'));
 for(const key of ['vpn-mesh-network','vpn-mesh-ip']){
  const controls=attached.filter(e=>e.name===key);
  assert.equal(controls.length,1,key);
  assert.equal(controls[0],vm.runInContext(`configInputs.find(e=>e.key===${JSON.stringify(key)}).input`,context));
 }
 assert.equal(vm.runInContext('plannerControl("config-mesh-manual-ip") === configInputs[2].input',context),true);
 vm.runInContext('showConfigSaveError({message:"invalid address",fieldErrors:{"vpn-mesh-ip":"地址冲突"}})',context);
 assert.equal(vm.runInContext('mode.value',context),'manual');
 assert.equal(vm.runInContext('plannerControl("config-mesh-address-manual").hidden',context),false);
 assert.equal(vm.runInContext('plannerControl("config-mesh-manual-ip").focused',context),true);
 let body;context.api=async(path,options)=>{body=JSON.parse(options.body);return {revision:'one-field'}};
 vm.runInContext('configInputs[2].input.value="10.77.1.8";configInputs[2].input.dispatchEvent(new Event("input"))',context);
 await vm.runInContext('configInputs[2].saveButton.listeners.click()',context);
 assert.deepEqual(body.fields,{'vpn-mesh-ip':'10.77.1.8'});
});

test("server wizard can skip account creation with no accounts or with existing accounts",async()=>{
 for(const accounts of [[],[{username:'existing-user'}]]){
  const {context,elements,calls}=await optionalServerWizardPage();
  await elements.get('vpn-wizard-next').listeners.click();
  context.savedAccounts={revision:'accounts-original',accounts};
  vm.runInContext('renderVPNWizardAccount(savedAccounts)',context);
  assert.equal(elements.get('vpn-wizard-skip').hidden,false);
  assert.match(elements.get('vpn-wizard-step').textContent,/VPN 账号（可选）/);
  elements.get('vpn-wizard-user').value='unfinished-user';elements.get('vpn-wizard-password').value='x';
  vm.runInContext('setConfigError($("vpn-wizard-password"),"too short",$("vpn-wizard-password-error"));setVPNWizardPasswordVisible(true)',context);
  const count=calls.length;
  await elements.get('vpn-wizard-skip').listeners.click();
  assert.equal(vm.runInContext('vpnWizard.step',context),2);
  assert.equal(elements.get('vpn-wizard-user').value,'');assert.equal(elements.get('vpn-wizard-password').value,'');
  assert.equal(elements.get('vpn-wizard-password-error').hidden,true);
  assert.equal(vm.runInContext('vpnWizard.account===savedAccounts',context),true);
  assert.equal(calls.length,count);
  await elements.get('vpn-wizard-back').listeners.click();
  assert.equal(vm.runInContext('vpnWizard.step',context),1);
  await elements.get('vpn-wizard-next').listeners.click();
  assert.equal(vm.runInContext('vpnWizard.step',context),2);
 }
});

test("skipping the server account step does not bypass final authentication validation",async()=>{
 const {context,elements}=await optionalServerWizardPage();
 await elements.get('vpn-wizard-next').listeners.click();
 vm.runInContext('vpnWizard.busy=true',context);
 await elements.get('vpn-wizard-skip').listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),1);
 vm.runInContext('vpnWizard.busy=false',context);
 await elements.get('vpn-wizard-skip').listeners.click();
 await elements.get('vpn-wizard-skip').listeners.click();
 let validated=false,puts=0;
 context.api=async(path,options)=>{
  if(path==='vpn-server-validate'){validated=true;const e=new Error('Required VPN accounts are missing');e.fieldErrors={'vpn-require-account':'Required VPN accounts are missing'};throw e}
  if(options?.method==='PUT')puts++;
 };
 await elements.get('vpn-wizard-skip').listeners.click();
 assert.equal(validated,true);assert.equal(puts,0);
 assert.equal(vm.runInContext('vpnWizard.step',context),1);
 assert.match(elements.get('vpn-wizard-result').textContent,/Required VPN accounts/);
});

test("server wizard blocks Next until async certificate paths finish loading",async()=>{
 const {context,elements}=await optionalServerWizardPage();
 context.options.push(...[{key:'vpn-tls-cert',value:'/saved/server.pem'},{key:'vpn-tls-key',value:'/saved/server.key'}].map(f=>({...f,group:'独立 VPN'})));
 vm.runInContext('renderConfigFields(options,{},"server")',context);
 let resolveFiles;const delayed=new Promise(resolve=>resolveFiles=resolve);const requests=[];
 context.api=async(path,options)=>{requests.push(path);if(path==='vpn-server-files')return delayed;if(path==='vpn-server-validate')return {ok:true};if(path==='vpn-accounts')return {revision:'a1',accounts:[]};throw new Error(path)};
 const opening=vm.runInContext('openVPNWizard()',context);
 assert.equal(elements.get('vpn-wizard-next').disabled,true);
 assert.equal(elements.get('vpn-wizard-next')['aria-busy'],'true');
 assert.match(elements.get('vpn-wizard-next').textContent,/加载/);
 await elements.get('vpn-wizard-next').listeners.click();
 assert.deepEqual(requests,['vpn-server-files']);
 assert.equal(vm.runInContext('vpnWizard.step',context),0);
 assert.equal(elements.get('vpn-wizard-result').hidden,true);
 resolveFiles({'vpn-tls-cert':{path:'/saved/server.pem',revision:'cert1'},'vpn-tls-key':{path:'/saved/server.key',revision:'key1'}});
 await opening;
 assert.equal(elements.get('vpn-wizard-next').disabled,false);
 assert.equal(elements.get('vpn-wizard-next')['aria-busy'],'false');
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tls-key").input.value',context),'/saved/server.key');
 assert.equal(vm.runInContext('vpnWizard.filesNotice.panel.hidden',context),true);
 await elements.get('vpn-wizard-next').listeners.click();
 assert.equal(vm.runInContext('vpnWizard.step',context),1);
});

test("failed wizard path loading stays blocked and retries without duplicate requests or lost edits",async()=>{
 const {context,elements}=await optionalServerWizardPage();
 let attempts=0,resolveRetry;
 const delayed=new Promise(resolve=>resolveRetry=resolve);
 context.api=async(path)=>{assert.equal(path,'vpn-server-files');attempts++;if(attempts===1)throw new Error('request timed out');return delayed};
 await vm.runInContext('openVPNWizard()',context);
 assert.equal(elements.get('vpn-wizard-next').disabled,true);
 assert.equal(vm.runInContext('vpnWizard.filesNotice.retry.hidden',context),false);
 assert.match(vm.runInContext('vpnWizard.filesNotice.message.textContent',context),/读取失败.*request timed out/);
 await elements.get('vpn-wizard-next').listeners.click();assert.equal(attempts,1);
 vm.runInContext('vpnWizard.fields.get("vpn-quic-listen").input.value="0.0.0.0:9444"',context);
 const retry=vm.runInContext('vpnWizard.filesNotice.retry.listeners.click()',context);
 await vm.runInContext('vpnWizard.filesNotice.retry.listeners.click()',context);
 assert.equal(attempts,2);assert.equal(elements.get('vpn-wizard-next').disabled,true);
 resolveRetry({});await retry;
 assert.equal(elements.get('vpn-wizard-next').disabled,false);
 assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-quic-listen").input.value',context),'0.0.0.0:9444');
});

test("stale file responses cannot unlock a newly opened wizard",async()=>{
 const {context,elements}=await optionalServerWizardPage();
 let firstResolve,secondResolve,count=0;
 const first=new Promise(resolve=>firstResolve=resolve),second=new Promise(resolve=>secondResolve=resolve);
 context.api=async()=>++count===1?first:second;
 const old=vm.runInContext('openVPNWizard()',context);
 const current=vm.runInContext('openVPNWizard()',context);
 firstResolve({});await old;
 assert.equal(elements.get('vpn-wizard-next').disabled,true);
 assert.equal(vm.runInContext('vpnWizard.serverFilesState',context),'loading');
 secondResolve({});await current;
 assert.equal(elements.get('vpn-wizard-next').disabled,false);
});

test("mesh identity generation supports both pages and only fills drafts after explicit submission", async () => {
  for (const wizard of [false,true]) {
    const {context,elements}=await page();
    context.identityFields=["vpn-mesh-node-id","vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key"].map(key=>({key,value:key==="vpn-mesh-node-id"?"server-d":"/old/"+key}));
    context.document.getElementById("vpn-wizard").querySelectorAll=()=>[];
    context.wizardMode=wizard;
    vm.runInContext(`state={authenticated:true,role:"server"};revision="v1";renderConfigFields(identityFields,{},"server");$("mesh-identity").showModal=function(){this.open=true};`,context);
    const calls=[];
    context.api=async(route,options)=>{
      if(!options)return Object.fromEntries(context.identityFields.map(f=>[f.key,{path:f.value,revision:"old"}]));
      calls.push([route,JSON.parse(options.body)]);
      return {files:{"vpn-mesh-ca":{path:"/new/ca.pem",revision:"new"},"vpn-mesh-cert":{path:"/new/node.pem",revision:"new"},"vpn-mesh-key":{path:"/new/node.key",revision:"new"}},ca_pem:"PUBLIC CA",ca_key_path:"/new/ca.key"};
    };
    if(wizard)await vm.runInContext('openVPNWizard()',context);
    vm.runInContext('var identityFieldsMap=wizardMode?vpnWizard.fields:new Map(configInputs.map(e=>[e.key,e]));meshIdentityButton(()=>identityFieldsMap,wizardMode).listeners.click()',context);
    assert.equal(elements.get("mesh-identity").open,true);
    await elements.get("mesh-identity-form").listeners.submit({preventDefault(){}});
    assert.equal(calls.length,0,"implicit submit must not generate credentials");
    await elements.get("mesh-identity-form").listeners.submit({preventDefault(){},submitter:elements.get("mesh-identity-generate")});
    assert.deepEqual(calls,[["vpn-mesh-identity",{node_id:"server-d",mode:"existing-ca",revision:"v1",preserve_ca:false,ca_path:"/old/vpn-mesh-ca"}]]);
    assert.equal(vm.runInContext('identityFieldsMap.get("vpn-mesh-cert").input.value',context),"/new/node.pem");
    assert.equal(elements.get("mesh-identity-public").value,"PUBLIC CA");
    assert.equal(vm.runInContext('identityFieldsMap.get("vpn-mesh-cert").original ?? identityFieldsMap.get("vpn-mesh-cert").entry.original',context),"/old/vpn-mesh-cert");
    context.api=async(route,options)=>{calls.push([route,JSON.parse(options.body)]);return {files:{"vpn-mesh-key":{path:"/csr/node.key",revision:"csr"},"vpn-mesh-cert":{path:"/csr/node.pem"}},csr_pem:"PUBLIC CSR"};};
    elements.get("mesh-identity-mode").value="csr";
    elements.get("mesh-identity-mode").listeners.change();
    assert.equal(elements.get("mesh-identity-preserve-row").hidden,true);
    await elements.get("mesh-identity-form").listeners.submit({preventDefault(){},submitter:elements.get("mesh-identity-generate")});
    assert.equal(calls.at(-1)[1].mode,"csr");
    assert.equal(calls.at(-1)[1].preserve_ca,false);
    assert.equal(vm.runInContext('identityFieldsMap.get("vpn-mesh-cert").input.value',context),"/csr/node.pem");
    assert.equal(vm.runInContext('identityFieldsMap.get("vpn-mesh-ca").input.value',context),"/new/ca.pem");
    assert.equal(elements.get("mesh-identity-public").value,"PUBLIC CSR");
    context.selectedCertificate={size:10,text:async()=>"signed PEM"};
    context.api=async(route,options)=>{
      if(!options)return {"vpn-mesh-cert":{path:"/old/vpn-mesh-cert",revision:"old"}};
      calls.push([route,JSON.parse(options.body)]);return {path:"/csr/uploaded.pem",revision:"signed"};
    };
    await vm.runInContext(wizard ? 'runVPNWizard("server-file",{key:"vpn-mesh-cert",selected:selectedCertificate})' : 'uploadVPNConfigFile(identityFieldsMap.get("vpn-mesh-cert"),selectedCertificate)',context);
    assert.deepEqual(calls.at(-1),["vpn-server-files",{field:"vpn-mesh-cert",path:"/csr/node.pem",revision:"",content:"signed PEM",create:true}]);
    assert.equal(vm.runInContext('identityFieldsMap.get("vpn-mesh-cert").input.value',context),"/csr/uploaded.pem");
    context.api=async()=>{throw Error("generation failed")};
    await elements.get("mesh-identity-form").listeners.submit({preventDefault(){},submitter:elements.get("mesh-identity-generate")});
    assert.equal(vm.runInContext('identityFieldsMap.get("vpn-mesh-key").input.value',context),"/csr/node.key");
    assert.match(elements.get("mesh-identity-status").textContent,/generation failed/);
    assert.equal(vm.runInContext('configSaving',context),false);
  }
});

test("certificate manager is server-only and requires explicit create, issue and download actions",async()=>{
 const {context,elements}=await page();
 context.records=[{id:"installed",kind:"ca",name:"Organization CA",can_sign:true,expires:"2031-12-11T00:00:00Z",fingerprint:"11:22"}];
 const calls=[];let downloaded;
 context.saveAdminDownload=(blob,name)=>{downloaded={blob,name}};
 context.api=async(route,options)=>{
  calls.push([route,options?JSON.parse(options.body):null,options?.responseType]);
  if(!options)return {records:context.records};
  const body=JSON.parse(options.body);
  if(body.action==="create-ca") {const r={id:"ca-12345",kind:"ca",name:body.name,can_sign:true,expires:"2036-12-11T00:00:00Z",fingerprint:"33:44"};context.records.push(r);return r;}
  if(body.action==="issue-node") {const r={id:"mesh-identity-12345",kind:"node",node_id:body.node_id,issuer_id:body.id,issuer:"Organization CA",expires:"2027-12-11T00:00:00Z",fingerprint:"55:66"};context.records.push(r);return r;}
  if(body.action==="export-node")return {zip:"node files only"};
  throw Error("unexpected action");
 };
 vm.runInContext('state={role:"client"};updateNavigationRole("client")',context);
 assert.equal(elements.get("vpn-certificates-nav").hidden,true);
 await vm.runInContext('loadCertificateManager()',context);assert.equal(calls.length,0);
 vm.runInContext('state={role:"server"};updateNavigationRole("server")',context);
 assert.equal(elements.get("vpn-certificates-nav").hidden,false);
 await vm.runInContext('loadCertificateManager()',context);
 assert.equal(elements.get("certificate-ca-count").textContent,"1");
 assert.equal(downloaded,undefined,"reading metadata must never download a key");
 elements.get("certificate-ca-name").value="Branch CA";
 await elements.get("certificate-ca-form").listeners.submit({preventDefault(){}});
 assert.equal(calls.length,1,"implicit Enter must not create a CA");
 await elements.get("certificate-ca-form").listeners.submit({preventDefault(){},submitter:elements.get("certificate-ca-create")});
 assert.equal(calls[1][1].action,"create-ca");
 assert.equal(elements.get("certificate-issuer").value,"ca-12345");
 elements.get("certificate-node-id").value="server-d";
 await elements.get("certificate-node-form").listeners.submit({preventDefault(){},submitter:elements.get("certificate-node-issue")});
 assert.deepEqual(calls[3][1],{action:"issue-node",id:"ca-12345",node_id:"server-d"});
 assert.equal(elements.get("certificate-node-count").textContent,"1");
 await vm.runInContext('runCertificateAction("export-node",certificateView.records.find(r=>r.kind==="node"))',context);
 assert.equal(calls.at(-1)[2],"blob");assert.equal(downloaded.name,"sgate-mesh-node-server-d.zip");
 assert.equal(calls.some(([path])=>path!=="vpn-certificates"),false);
});

test("certificate import and draft adoption preserve unrelated settings and reject another node identity",async()=>{
 const {context,elements}=await page();
 context.identityFields=["vpn-mesh-node-id","vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key","vpn-network"].map(key=>({key,value:key==="vpn-mesh-node-id"?"server-d":key==="vpn-network"?"10.77.0.0/16":"/old/"+key}));
 vm.runInContext('state={role:"server"};revision="r1";renderConfigFields(identityFields,{},"server");',context);
 context.btoa=text=>Buffer.from(text,"binary").toString("base64");
 elements.get("certificate-import-file").files=[{size:4,arrayBuffer:async()=>new Uint8Array([80,75,1,2]).buffer}];
 const record={id:"mesh-identity-12345",kind:"node",node_id:"server-d",expires:"2027-12-11T00:00:00Z",fingerprint:"11:22"},calls=[];
 context.record=record;
 context.api=async(route,options)=>{
  const body=options?JSON.parse(options.body):null;calls.push([route,body]);
  if(!options)return {records:[record]};
  if(body.action==="import-node")return record;
  if(body.action==="use-node")return {node_id:"server-d",files:Object.fromEntries(["vpn-mesh-ca","vpn-mesh-cert","vpn-mesh-key"].map(key=>[key,{path:"/imported/"+key,revision:"new"}]))};
  throw Error("unexpected request");
 };
 await vm.runInContext('runCertificateAction("import-node")',context);
 assert.deepEqual(calls[0],['vpn-certificates',{action:"import-node",archive:"UEsBAg=="}]);
 assert.equal(elements.get("certificate-import-file").value,"");
 await vm.runInContext('runCertificateAction("use-node",record)',context);
 assert.deepEqual(calls.at(-1),['vpn-certificates',{action:"use-node",id:record.id,revision:"r1"}]);
 assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-mesh-cert").input.value',context),"/imported/vpn-mesh-cert");
 assert.equal(vm.runInContext('configInputs.find(e=>e.key==="vpn-network").input.value',context),"10.77.0.0/16");
 assert.equal(calls.some(([route])=>route==="config"||route==="apply"),false);
 const before=calls.length;record.node_id="server-e";
 await vm.runInContext('runCertificateAction("use-node",record)',context);
 assert.equal(calls.length,before);assert.match(elements.get("certificates-status").textContent,/节点 ID/);
});

test("certificate responses after logout cannot repopulate lists or download private files",async()=>{
 const {context,elements}=await page();vm.runInContext('state={role:"server"}',context);
 let release,downloads=0;context.api=()=>new Promise(resolve=>release=resolve);context.saveAdminDownload=()=>downloads++;
 const pending=vm.runInContext('runCertificateAction("export-ca",{id:"installed"})',context);
 vm.runInContext('epoch++;clearCertificateManager()',context);release({zip:"sensitive backup"});await pending;
 assert.equal(downloads,0);assert.equal(elements.get("certificate-ca-list").children.length,0);assert.equal(elements.get("vpn-certificates-nav").hidden,true);
});

test("certificate archive requests use authenticated POST and do not pass download options into fetch",async()=>{
 const {context}=await page();let request;const blob={archive:true};
 context.fetch=async(path,options)=>{request={path,options};return {ok:true,headers:{get:()=>"application/zip"},blob:async()=>blob}};
 vm.runInContext('state={csrf:"csrf-token"}',context);
 const response=await vm.runInContext('api("vpn-certificates",{method:"POST",body:JSON.stringify({action:"export-ca",id:"installed"}),responseType:"blob"})',context);
 assert.equal(response,blob);assert.equal(request.options.credentials,"same-origin");assert.equal(request.options.headers["X-CSRF-Token"],"csrf-token");assert.equal(request.options.responseType,undefined);
});

test("active mesh access saves report live application without requesting apply and retain other drafts",async()=>{
 for(const live of [true,false]){
  const {context,elements}=await page();context.fields=[{key:"vpn-mesh-access-file",value:"saved.json"},{key:"vpn-mtu",value:"1280"}];
  vm.runInContext('state={role:"server"};renderConfigFields(fields,{},"server");configInputs[1].input.value="1300";configInputs[1].input.listeners.input()',context);
  const dialog=elements.get("vpn-managed-file");dialog.showModal=()=>{};dialog.close=()=>dialog.listeners.close();
  const calls=[];context.api=async(path,options)=>{calls.push([path,options]);if(!options)return {path:"saved.json",revision:"old",access:[{id:"node-b",ip:"192.0.2.20",has_key:true}]};return {path:"saved.json",revision:"next",live_applied:live};};
  await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
  await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
  assert.match(elements.get("notice").textContent,live?/在线生效，无需重启/:/保存路径并应用/);
  assert.equal(vm.runInContext('configInputs[1].input.value',context),"1300");
  assert.equal(calls.length,2);assert.equal(calls[1][0],"vpn-server-files");assert.equal(calls[1][1].method,"PUT");
  assert.match(elements.get("pending-label").textContent,/未保存修改/);
 }
});

test("host service permissions have a real switch, separate drafts and translated mesh category", async () => {
 const {context,elements}=await page();
 context.options=[{key:"vpn-host-services-enabled",value:"false",validation:{type:"boolean",choices:["true","false"]}},{key:"vpn-host-services-sources",value:""},{key:"vpn-host-services-ports",value:""}].map(x=>({...x,group:"独立 VPN"}));
 vm.runInContext('state={authenticated:true,role:"server"};revision="v1";renderConfigFields(options,{},"server")',context);
 const entries=vm.runInContext('configInputs',context);
 const enabled=entries.find(x=>x.key==="vpn-host-services-enabled");
 assert.equal(enabled.input.type,"checkbox");assert.equal(enabled.input.checked,false);
 enabled.input.checked=true;enabled.input.listeners.input();
 const edits=JSON.parse(vm.runInContext('JSON.stringify(configEdits())',context));
 assert.deepEqual(edits,{"vpn-host-services-enabled":"true"});
 assert.equal(vm.runInContext('vpnParameterFamily("host-services").id',context),"mesh");
 const flatten=node=>[node,...node.children.flatMap(flatten)];
 assert.match(flatten(elements.get("config-fields")).map(n=>n.textContent||"").join(" "),/允许 VPN 内网访问本机服务/);
});

test("mesh member editor saves and reopens an empty list without inventing a required row",async()=>{
 const {context,elements}=await page();
 vm.runInContext('renderConfigFields([{key:"vpn-mesh-members-file",value:"members.json",group:"独立 VPN"}],{},"server")',context);
 const dialog=vm.runInContext('$("vpn-managed-file")',context);dialog.showModal=()=>{dialog.open=true};dialog.close=()=>{dialog.open=false;dialog.listeners.close()};
 let members=[{id:"server-b",endpoints:["quic://192.0.2.2:8447"]}],saved=[];
 context.api=async(path,options)=>{
  if(!options)return {path:"members.json",revision:"v"+saved.length,members};
  const body=JSON.parse(options.body);saved.push(body);members=body.members;return {path:"members.json",revision:"v"+saved.length};
 };
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 const row=vm.runInContext('vpnManagedEditor.rows[0]',context);row.element.remove=()=>{};row.removeButton.listeners.click();
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.equal(saved.length,1);assert.deepEqual(saved[0].members,[]);assert.equal(dialog.open,false);
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 assert.equal(vm.runInContext('vpnManagedEditor.rows.length',context),0);
 await elements.get("vpn-managed-file-form").listeners.submit({preventDefault(){},submitter:elements.get("vpn-managed-file-save")});
 assert.equal(saved.length,2);assert.deepEqual(saved[1].members,[]);
 await vm.runInContext('openVPNManagedFile(configInputs[0])',context);
 elements.get("vpn-managed-file-add").listeners.click();assert.equal(vm.runInContext('vpnManagedEditor.rows.length',context),1);
});

test("multi-hop topology draws actual adjacent edges with per-hop protocols", async()=>{
 const {context,elements}=await page();
 context.view={enabled:true,role:"server",mesh_nodes:[
  {id:"d",self:true,online:true},
  {id:"c",online:true,hops:1,next_hop:"c",transport:"tcp",relay:true,path:["d","c"],path_links:[{from:"d",to:"c",transport:"tcp",state:"connected",source:"local",age_ms:0}]},
  {id:"b",online:true,hops:2,next_hop:"c",transport:"tcp",path:["d","c","b"],path_links:[{from:"d",to:"c",transport:"tcp",state:"connected",age_ms:0},{from:"c",to:"b",transport:"quic",state:"connected",age_ms:1000}]},
  {id:"a",online:true,hops:3,next_hop:"c",transport:"tcp",path:["d","c","b","a"],path_links:[{from:"d",to:"c",transport:"tcp",state:"connected",age_ms:0},{from:"c",to:"b",transport:"quic",state:"connected",age_ms:1000},{from:"b",to:"a",transport:"wss",state:"connected",age_ms:2000}]}
 ]};
 const model=JSON.parse(vm.runInContext('JSON.stringify(meshTopologyModel(view.mesh_nodes))',context));
 assert.deepEqual(model.edges.map(e=>[e.from,e.to,e.transport]),[["d","c","tcp"],["c","b","quic"],["b","a","wss"]]);
 assert.equal(vm.runInContext('meshRouteText(view.mesh_nodes[3],view.mesh_nodes[0])',context),'d → c → b → a');
 vm.runInContext('renderVPNMeshTopology(view)',context);
 const canvas=elements.get('vpn-mesh-topology').children[2].children[0];
 canvas.children.find(e=>e.dataset.meshNode==='a').listeners.click();
 const text=e=>[e.textContent||'',...e.children.map(text)].join(' ');
 assert.match(text(elements.get('vpn-mesh-topology')),/d → c → b → a/);
 assert.match(text(elements.get('vpn-mesh-topology')),/WSS · 已连接/);
 assert.equal(vm.runInContext('vpnMeshView.positions.get("a").x>vpnMeshView.positions.get("b").x',context),true);
 vm.runInContext('vpnMeshView.scroll.scrollLeft=350; view.mesh_nodes[3].path_links[2].age_ms=16000;renderVPNMeshTopology(view)',context);
 assert.equal(vm.runInContext('vpnMeshView.scroll.scrollLeft',context),350);
 assert.match(text(elements.get('vpn-mesh-topology')),/WSS · 已过期/);
});

test("multi-hop topology does not guess missing remote protocols or cyclic paths",async()=>{
 const {context}=await page();
 context.self={id:'d'};context.node={id:'a',online:true,hops:3,next_hop:'c',transport:'tcp',path:['d','c','b','a']};
 const hops=JSON.parse(vm.runInContext('JSON.stringify(meshNodeHops(node,self))',context));
 assert.deepEqual(hops.map(h=>[h.transport,h.state]),[['tcp','connected'],['','unknown'],['','unknown']]);
 vm.runInContext("node.path=['d','c','d','a']",context);
 assert.equal(vm.runInContext('meshRouteText(node,self)',context),'d → c → … → a');
});

test("client P2P is a separate step and skip disables saved auto without saving ICE drafts", async () => {
  for (const transport of ["udp", "quic"]) {
    const {context, elements} = await page();
    context.wizardFields = [
      {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
      {key:"vpn-server",value:transport + "://vpn.example.com:8444/vpn"},
      {key:"vpn-peer-mode",value:"auto",validation:{type:"enum",choices:["relay","auto"]}},
      {key:"vpn-ice-servers-file",value:"ice.json"},
      {key:"vpn-tls-skip-verify",value:"false",validation:{type:"boolean",choices:["true","false"]}},
      {key:"vpn-tls-ca",value:"trusted.pem"},
    ];
    context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
    vm.runInContext(`
      state = {authenticated:true,role:"client"}; revision="cfg";
      renderConfigFields(wizardFields, {}, "client"); openVPNWizard();
    `, context);
    const calls = [];
    context.api = async (path, options) => {
      calls.push([path,options ? JSON.parse(options.body) : null]);
      if (path === "vpn-profiles") return {items:[]};
      if (path === "vpn-accounts") return {accounts:[]};
      if (path === "vpn-test") return {ok:true,stage:"datagram",elapsed_ms:10};
      return {revision:"next",applied:true};
    };
    const click = id => elements.get("vpn-wizard-" + id).listeners.click();
    assert.equal(elements.get("vpn-wizard-p2p").hidden,true);
    assert.equal(vm.runInContext('vpnWizardFieldStep("vpn-tls-ca")',context),1);
    assert.equal(vm.runInContext('vpnWizardFieldStep("vpn-tls-skip-verify")',context),1);
    await click("next");
    const caFile = vm.runInContext('vpnWizard.imports.get("ca").file',context);
    caFile.value = "pending.pem";
    await click("next");
    assert.equal(vm.runInContext('vpnWizard.step', context),1);
    caFile.value = "";
    await click("next");
    assert.equal(elements.get("vpn-wizard-p2p").hidden,false);
    assert.equal(elements.get("vpn-wizard-skip").hidden,false);
    vm.runInContext('vpnWizard.fields.get("vpn-ice-servers-file").input.value="draft.json"',context);
    assert.equal(vm.runInContext('$("vpn-wizard-server-fields").children.includes(vpnWizard.fields.get("vpn-tls-ca").row)', context), true);
    await click("skip");
    assert.equal(elements.get("vpn-wizard-finish").hidden,false);
    assert.equal(calls.length,2);
    await click("test");
    await click("apply");
    const fields = {"vpn-peer-mode":"relay"};
    assert.deepEqual(calls,[["vpn-profiles",null],["vpn-accounts",null],["vpn-test",{fields}],["config",{fields,revision:"cfg",apply:true}]]);
  }
});

test("client P2P verifies TLS by default and skips it only on explicit opt-in", async () => {
  const {context, elements} = await page();
  context.wizardFields = [
    {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
    {key:"vpn-server",value:"tcp://vpn.example.com:8444/vpn"},
    {key:"vpn-peer-skip-verify",value:"false",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-peer-mode",value:"relay",validation:{type:"enum",choices:["relay","auto"]}},
    {key:"vpn-tls-skip-verify",value:"true",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-tls-ca",value:""},
  ];
  context.document.getElementById("vpn-wizard").querySelectorAll = () => [];
  vm.runInContext(`
    state = {authenticated:true,role:"client"};
    renderConfigFields(wizardFields, {}, "client"); openVPNWizard(); showVPNWizardStep(2);
    const mode = vpnWizard.fields.get("vpn-peer-mode").input;
    mode.value="auto"; mode.listeners.change();
  `,context);
  const edits = () => JSON.parse(vm.runInContext("JSON.stringify(vpnWizardEdits())",context));
  assert.deepEqual(edits(),{"vpn-peer-mode":"auto","vpn-tls-skip-verify":"false"});
  const skip = vm.runInContext('vpnWizard.fields.get("vpn-peer-skip-verify")',context);
  assert.equal(skip.row.hidden,false);
  assert.equal(skip.input.checked,false);
  skip.input.checked = true;
  skip.input.listeners.input();
  assert.deepEqual(edits(),{"vpn-peer-mode":"auto","vpn-peer-skip-verify":"true"});
  assert.equal(vm.runInContext('vpnWizard.fields.get("vpn-tls-ca").row.hidden',context),false);
  await elements.get("vpn-wizard-next").listeners.click();
  assert.equal(elements.get("vpn-wizard-finish").hidden,false);
  vm.runInContext('vpnWizard.selectedProfile = {id:"pick"}; vpnWizard.profiles = {revision:"p1"}',context);
  const payload = () => vm.runInContext("wizardProfilePayload({fields:vpnWizardEdits()})",context);
  assert.equal(payload().fields["vpn-peer-skip-verify"],"true");
  skip.input.checked = false;
  skip.input.listeners.input();
  assert.equal(payload().fields["vpn-peer-skip-verify"],"false");
  skip.input.checked = true;
  skip.input.listeners.input();
  elements.get("vpn-wizard-back").listeners.click();
  elements.get("vpn-wizard-skip").listeners.click();
  assert.deepEqual(edits(),{});
  assert.equal(skip.row.hidden,true);
});

test("client server list saves independent credentials and switches by ID only", async () => {
  const {context, elements} = await page();
  const el = id => context.document.getElementById("profile-" + id);
  context.document.getElementById("vpn-profiles").querySelectorAll = () => [];
  const calls = [];
  context.api = async (path, options) => {
    if (options) {
      const input = JSON.parse(options.body);
      calls.push(input);
      if (input.action === "test") return {ok:false,stage:"auth",error:"VPN network mismatch; expected vpn-network=10.99.0.0/16"};
      return {ok:true};
    }
    return {revision:"v1",network:"10.77.0.0/16", items:[{name:"B",network:"10.88.0.0/16",id:"id-b",server:"quic://b:8444/vpn",ca:"b.pem",account:true,username:"alice"}]};
  };
  context.window.confirm = () => true;
  vm.runInContext('state={role:"client",authenticated:true};updateNavigationRole("client");loadConfig=async()=>{}',context);
  assert.equal(elements.get("vpn-profiles-nav").hidden,false);
  assert.equal(elements.get("vpn-accounts-nav").hidden,true);
  await vm.runInContext('runVPNProfiles("load")',context);
  assert.equal(el("network").value,"10.77.0.0/16");
  el("network").value="10.88.0.0/16";
  el("name").value="B"; el("server").value="quic://b:8444/vpn";
  el("file").files=[{size:65,text:async()=>"ab".repeat(32)+"\n"}];
  await el("file").listeners.change();
  el("user").value="alice";el("password").value="test-private";
  await el("test").listeners.click();
  assert.equal(calls.length,1);
  assert.equal(calls[0].action,"test");
  assert.equal(calls[0].network,"10.88.0.0/16");
  assert.equal(el("password").value,"test-private");
  assert.equal(el("test-result").hidden,false);
  assert.match(el("test-result").textContent,/10\.99\.0\.0\/16/);
  assert.equal(el("network").value,"10.88.0.0/16");
  el("form").listeners.input();
  assert.equal(el("test-result").hidden,true);
  calls.length=0;
  await el("form").listeners.submit({preventDefault(){}});
  assert.equal(calls[0].network,"10.88.0.0/16");
  assert.equal(calls.length,1);
  assert.equal(calls[0].action,"add");
  assert.equal(calls[0].key,"ab".repeat(32));
  assert.equal(calls[0].username,"alice");
  assert.equal(el("password").value,"");
  assert.equal(el("key").value,"");
  await el("list").children[0].children[1].children[2].listeners.click();
  assert.deepEqual(calls[1],{action:"select",revision:"v1",id:"id-b"});
  const actions = el("list").children[0].children[1].children;
  await actions[1].listeners.click();
  assert.deepEqual(calls[2],{action:"test",revision:"v1",id:"id-b"});
  actions[0].listeners.click();
  assert.equal(el("user").value,"alice");
  assert.equal(el("server").value,"quic://b:8444/vpn");
  assert.equal(el("network").value,"10.88.0.0/16");
  assert.equal(el("key").required,false);
  el("network").value="10.77.0.0/24";
  await el("test").listeners.click();
  assert.equal(calls[3].action,"test");
  assert.equal(calls[3].id,"id-b");
  await el("form").listeners.submit({preventDefault(){}});
  assert.deepEqual(calls[4],{action:"edit",ca:"b.pem",skip_verify:false,peer_skip_verify:false,revision:"v1",id:"id-b",name:"B",server:"quic://b:8444/vpn",network:"10.77.0.0/24",username:"alice",password:"",key:""});
  assert.equal(el("key").required,true);
  actions[0].listeners.click();
  el("key").value="ab".repeat(32);
  el("cancel").listeners.click();
  assert.equal(el("key").value,"");
  assert.equal(el("cancel").hidden,true);
  vm.runInContext('updateNavigationRole("server")',context);
  assert.equal(elements.get("vpn-profiles-nav").hidden,true);
  assert.equal(elements.get("vpn-accounts-nav").hidden,false);
});

test("client wizard groups server, subnet and shared key with credentials and validates on step two", async () => {
  const {context,elements} = await page();
  elements.get("vpn-wizard").querySelectorAll = () => [];
  context.options = [
    {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
    {key:"vpn-server",value:"",validation:{type:"vpn-url"}},
    {key:"vpn-network",value:"10.77.0.0/16"},
    {key:"vpn-key-file",value:"shared.key"},
    {key:"vpn-peer-mode",value:"relay",validation:{choices:["relay","auto"]}},
  ];
  const run = code => vm.runInContext(code,context);
  const click = id => elements.get("vpn-wizard-"+id).listeners.click();
  const calls = [];
  context.api = async path => { calls.push(path); if (path === "vpn-profiles") return {items:[]}; return {accounts:[],path:"account.json"}; };
  run('state={authenticated:true,role:"client"};renderConfigFields(options,{},"client");openVPNWizard()');
  for (const key of ["vpn-server","vpn-network","vpn-key-file"]) {
    const row = run('vpnWizard.fields.get("'+key+'").row');
    assert.ok(elements.get("vpn-wizard-server-fields").children.includes(row));
    assert.ok(!elements.get("vpn-wizard-fields").children.includes(row));
  }
  await click("next");
  assert.equal(run("vpnWizard.step"),1);
  assert.match(elements.get("vpn-wizard-step").textContent,/VPN 服务器与账号/);
  await click("next");
  assert.equal(run("vpnWizard.step"),1);
  assert.equal(run('vpnWizard.fields.get("vpn-server").input.focused'),true);
  run('vpnWizard.fields.get("vpn-server").input.value="udp://vpn.example:8445/vpn";vpnWizard.fields.get("vpn-network").input.value="10.88.2.1/16"');
  await click("next");
  assert.equal(run('vpnWizard.fields.get("vpn-network").input.focused'),true);
  run('vpnWizard.fields.get("vpn-network").input.value="10.88.0.0/16";vpnWizard.imports.get("key").secret.value="ab".repeat(32)');
  elements.get("vpn-wizard-user").value = "alice";
  click("back");
  await click("next");
  assert.equal(elements.get("vpn-wizard-user").value,"alice");
  await run('vpnWizard.addressTest.button.listeners.click()');
  assert.match(run('vpnWizard.addressTest.result.textContent'),/请先保存输入的 VPN 凭据/);
  await click("next");
  assert.match(elements.get("vpn-wizard-result").textContent,/请先导入/);
  elements.get("vpn-wizard-user").value="";
  run('vpnWizard.imports.get("key").secret.value=""');
  await click("next");
  assert.equal(run("vpnWizard.step"),2);
  assert.deepEqual(calls,["vpn-profiles","vpn-accounts"]);
});

test("client wizard selects saved VPN servers and shares additions with the server list", async () => {
  const {context,elements} = await page();
  const el = id => elements.get(id);
  el("vpn-wizard").querySelectorAll = () => [];
  context.options = [
    {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
    {key:"vpn-server",value:"tcp://a.example:8444/vpn",validation:{type:"vpn-url"}},
    {key:"vpn-network",value:"10.77.0.0/16"},
    {key:"vpn-key-file",value:"a.key"},
    {key:"vpn-tls-ca",value:"a.pem"},
    {key:"vpn-tls-skip-verify",value:"true",validation:{type:"boolean",choices:["true","false"]}},
    {key:"vpn-peer-mode",value:"relay",validation:{choices:["relay","auto"]}},
  ];
  const run = code => vm.runInContext(code,context);
  const click = id => el("vpn-wizard-"+id).listeners.click();
  const items = [
    {id:"a",name:"A",active:true,server:"tcp://a.example:8444/vpn",network:"10.77.0.0/16"},
    {id:"b",name:"B",ca:"b.pem",skip_verify:false,server:"tcp://b.example:8444/vpn",network:"10.88.0.0/16",account:true,username:"alice"},
  ];
  const calls = [];
  context.api = async (path,options) => {
    if (path === "vpn-accounts") throw new Error("current credentials unavailable");
    if (!options) return {items:[...items],revision:"p"+items.length,network:items[0].network};
    const body = JSON.parse(options.body);
    calls.push([path,body]);
    if (path === "vpn-profiles" && body.action === "add") {
      items.push({id:"c",name:body.name,server:body.server,network:body.network});
      return {id:"c",ok:true};
    }
    return {ok:true,revision:"next",applied:true};
  };
  run('state={authenticated:true,role:"client"};revision="cfg";renderConfigFields(options,{},"client");openVPNWizard()');
  await click("next");
  const select = el("wizard-profile");
  select.value = "b";
  select.listeners.change();
  assert.equal(run('vpnWizard.fields.get("vpn-server").input.value'),items[1].server);
  assert.equal(run('vpnWizard.fields.get("vpn-network").input.value'),items[1].network);
  assert.equal(run('vpnWizard.fields.get("vpn-key-file").row.hidden'),true);
  assert.equal(run('vpnWizard.fields.get("vpn-tls-ca").input.value'),"b.pem");
  assert.equal(run('vpnWizard.fields.get("vpn-tls-skip-verify").input.checked'),false);
  assert.equal(run('vpnWizard.fields.get("vpn-tls-skip-verify").input.disabled'),true);
  assert.match(el("wizard-profile-details").textContent,/alice/);
  await run('vpnWizard.addressTest.button.listeners.click()');
  assert.deepEqual(calls,[["vpn-test",{profile:{id:"b",revision:"p2"},fields:{"vpn-peer-mode":"relay"}}]]);
  select.value = "";
  select.listeners.change();
  assert.equal(run('vpnWizard.fields.get("vpn-server").input.value'),items[0].server);
  assert.equal(run('vpnWizard.fields.get("vpn-tls-ca").input.value'),"a.pem");
  assert.equal(run('vpnWizard.fields.get("vpn-tls-skip-verify").input.checked'),true);
  el("wizard-profile-add").listeners.click();
  await click("next");
  assert.equal(run("vpnWizard.step"),1);
  el("profile-name").value = "C";
  el("profile-server").value = "tcp://c.example:8444/vpn";
  el("profile-network").value = "10.99.0.0/16";
  el("profile-key").value = "be".repeat(32);
  await el("profile-test").listeners.click();
  assert.equal(items.length,2);
  await el("profile-form").listeners.submit({preventDefault(){}});
  assert.equal(select.value,"c");
  assert.equal(el("profile-list").children.length,3);
  assert.equal(el("profile-key").value,"");
  assert.equal(calls.some(([path]) => path==="config"),false);
  await click("next");
  await click("skip");
  await click("test");
  await click("apply");
  const profile = {id:"c",revision:"p3"};
  assert.deepEqual(calls.slice(-2),[["vpn-test",{fields:{},profile}],["config",{fields:{},profile,apply:true,revision:"cfg"}]]);
});

test("VPN server switch reconciles lost HTTP response without a second write", async () => {
  const {context,elements}=await page();
  context.document.getElementById("vpn-profiles").querySelectorAll=()=>[];
  context.window.confirm=()=>true;
  const calls=[];
  context.item={id:"b",name:"B",server:"tcp://b.example:8444/vpn"};
  context.api=async(path,options)=>{
    calls.push([path,options?.method || "GET"]);
    if(options) throw new TypeError("NetworkError");
    return {revision:"new",items:[{...context.item,active:true}]};
  };
  await vm.runInContext('state={role:"client",authenticated:true};loadConfig=async()=>{revision="updated"};runVPNProfiles("select",item)',context);
  assert.deepEqual(calls,[["vpn-profiles","POST"],["vpn-profiles","GET"]]);
  assert.equal(vm.runInContext("revision",context),"updated");
  assert.match(elements.get("profile-status").textContent,/已切换/);
});

test("VPN start and stop reconcile lost responses once and follow live state", async () => {
  const {context,elements}=await page();
  const run=code=>vm.runInContext(code,context);
  run('state={role:"client",authenticated:true};renderVPNControls({role:"client",enabled:true,state:"stopped"})');
  const calls=[];
  let current="connecting";
  context.api=async(path,options)=>{
    calls.push([path,options?.method||"GET"]);
    if(options) throw new TypeError("NetworkError");
    return {health:{vpn:{role:"client",enabled:true,state:current}}};
  };
  const start=run("controlVPN(true)");
  await run('controlVPN(true);controlVPN(false);runVPNProfiles("select",{id:"b"})');
  await start;
  assert.match(elements.get("notice").textContent,/连接中/);
  run('renderVPNControls({role:"client",enabled:true,state:"connected",client_ip:"10.77.3.2"})');
  assert.match(elements.get("notice").textContent,/已连接.*10.77.3.2/);
  await run("controlVPN(true)");
  current="stopped";
  await run("Promise.all([controlVPN(false),controlVPN(false)])");
  await run("controlVPN(false)");
  assert.match(elements.get("notice").textContent,/已停止/);
  assert.deepEqual(calls,[["vpn-start","POST"],["stats","GET"],["vpn-stop","POST"],["stats","GET"]]);
  run('notice("Other");renderVPNControls({role:"client",enabled:true,state:"connected"})');
  assert.equal(elements.get("notice").textContent,"Other");
});

test("VPN HTTP rejections remain visible and are not replayed", async () => {
  const {context,elements}=await page();
  const calls=[];
  context.api=async path=>{calls.push(path);throw Object.assign(new Error("Rejected"),{status:409})};
  await vm.runInContext('renderVPNControls({role:"client",enabled:true,state:"stopped"});controlVPN(true)',context);
  vm.runInContext('renderVPNControls({role:"client",enabled:true,state:"stopped"})',context);
  assert.equal(elements.get("notice").textContent,"Rejected");
  assert.deepEqual(calls,["vpn-start"]);
});

test("VPN fingerprint requires confirmation before saving a pin and never sends credentials", async () => {
  const {context} = await page();
  const el = id => context.document.getElementById("profile-" + id);
  context.document.getElementById("vpn-profiles").querySelectorAll = () => [];
  el("server").value = "quic://vpn.example:8444/vpn";
  el("skip").checked = true;
  el("key").value = "ab".repeat(32);
  el("ca").value = "existing.pem";
  const calls = [];
  context.api = async (path, options) => {
    calls.push([path, JSON.parse(options.body)]);
    return path === "vpn-certificate" ? {fingerprint:"ab".repeat(32), content:"PEM"} : {path:"pin.pem"};
  };
  context.window.confirm = () => false;
  await el("pin").listeners.click();
  assert.deepEqual(calls, [["vpn-certificate", {server:el("server").value}]]);
  assert.equal(el("ca").value, "existing.pem");
  assert.equal(el("skip").checked, true);
  context.window.confirm = text => text.includes("AB:AB") && text.includes(el("server").value);
  await el("pin").listeners.click();
  assert.deepEqual(calls[2], ["vpn-client-file", {kind:"pin",content:"PEM"}]);
  assert.equal(el("ca").value, "pin.pem");
  assert.equal(el("skip").checked, false);
});

test("client chart separates P2P from tunnel rates and counts each path once", async () => {
  const {context, elements} = await page();
  const run = code => vm.runInContext(code, context);
  const sample = (time_ms, tx, rx) => ({
    time_ms, tx_bytes: 10, rx_bytes: 20,
    health: { vpn: { role: "client", generation: "g", transport: "tcp", stats: {
      tx_ip_bytes: time_ms, rx_ip_bytes: 2*time_ms, noise_tx_bytes: 5, noise_rx_bytes: 10,
      direct_tx_ip_bytes: tx, direct_rx_ip_bytes: rx,
    } } },
  });
  context.before = sample(1000, 100, 200);
  context.after = sample(3000, 2148, 4296);
  run('previous=after; points=[trafficRates(after,before)]; $("traffic-source").value="vpn"; $("traffic-metric").value="total"; renderTrafficPeers(after); renderChartSeries(chartMetric())');
  assert.equal(run('chartMetric().keys.join()'), "vpnTotalTX,vpnTotalRX,p2pTX,p2pRX");
  assert.equal(run('points[0].totalTX'), 2024);
  assert.equal(run('points[0].totalRX'), 4048);
  assert.equal(run('trafficTotals(after).tx'), 5163);
  assert.equal(run('trafficTotals(after).rx'), 10326);
  assert.equal(elements.get("traffic-source-mesh").hidden,true);
  assert.equal(elements.get("traffic-source-p2p").hidden,false);
  assert.equal(elements.get("traffic-legend-label-2").textContent,"P2P 发送");
  assert.equal(elements.get("traffic-tooltip-label-3").textContent,"P2P 接收");
  assert.match(elements.get("traffic-ip-summary").textContent,/1.00 KiB\/s.*2.00 KiB\/s/);
  assert.equal(run('new Set(chartMetric().keys.map((_,i)=>chartSeriesColor(chartMetric(),i))).size'),4);
  run('$("traffic-metric").value="noise"');
  assert.equal(run("chartMetric().keys.join()"),"vpnNoiseTX,vpnNoiseRX");
  run('$("traffic-metric").value="business"; $("traffic-vpn-transport").value="tcp"');
  assert.equal(run('chartMetric().keys.join()'),"vpnTX,vpnRX");
  run('$("traffic-ip").value="stale"; $("traffic-source").value="p2p"; renderTrafficScope(); renderChartSeries(chartMetric())');
  assert.equal(run('chartMetric().keys.join()'),"p2pTX,p2pRX");
  assert.equal(run('chartSamples()[0].p2pRX'),2048);
  assert.equal(elements.get("traffic-vpn-transport").hidden,true);
  assert.equal(elements.get("traffic-quic-legend").hidden,true);
  context.after = sample(3000, 100, 200);
  assert.equal(run("trafficRates(after,before).p2pRX"),0);
  context.after = sample(3000, 5, 10);
  assert.equal(run("trafficRates(after,before).p2pTX"),null);
  context.after = sample(3000, 8000, 9000);
  context.after.health.vpn.generation = "new";
  assert.equal(run("trafficRates(after,before).p2pRX"),null);
  run('previous.health.vpn.role="server"; $("traffic-source").value="vpn"; $("traffic-vpn-transport").value="all"; renderTrafficScope()');
  assert.equal(elements.get("traffic-source-p2p").hidden,true);
  assert.equal(run("chartMetric().keys.join()"),"vpnTX,vpnRX");
});

test("client summary synchronizes four independent charts and ignores per-source filters", async () => {
  const {context, elements} = await page();
  const run = code => vm.runInContext(code, context);
  const sample = n => ({
    time_ms: n * 1000, tx_bytes: n * 10, rx_bytes: n * 20,
    health: {vpn: {role: "client", stats: {
      tx_ip_bytes: n * 30, rx_ip_bytes: n * 40, noise_tx_bytes: n, noise_rx_bytes: n * 2,
      direct_tx_ip_bytes: n * 50, direct_rx_ip_bytes: n * 60,
    }}},
  });
  context.before = sample(59);
  context.after = sample(60);
  run(`previous=after; points=[trafficRates(after,before)];
    $("traffic-ip").value="stale"; $("traffic-metric").value="noise"; $("traffic-vpn-transport").value="tcp";
    $("traffic-source").value="summary"; renderTrafficScope(); drawChart()`);
  assert.equal(elements.get("traffic-source-summary").hidden, false);
  assert.equal(elements.get("traffic-metric").hidden, true);
  const grid = elements.get("traffic-summary-grid");
  assert.equal(grid.children.length, 4);
  assert.equal(elements.get("traffic-single").hidden, true);
  const charts = grid.children.map(card => {
    const [header, canvas] = card.children, lines = [], labels = [];
    const drawing = {
      measureText(value) { return {width:value.length * 6}; }, scale() {}, setLineDash() {},
      beginPath() {}, moveTo() {}, lineTo() {}, fill() {}, fillText(t) { labels.push(t); }, arc() {},
      stroke() { if (this.lineWidth === 2) lines.push(this.strokeStyle); },
      closePath() {}, createLinearGradient() { return {addColorStop() {}}; },
    };
    canvas.clientWidth = 414;
    canvas.clientHeight = 170;
    canvas.getBoundingClientRect = () => ({width:414,height:170,left:0,top:0});
    canvas.getContext = () => drawing;
    return {canvas, header, lines, labels};
  });
  run('points.push({...points[0], time_ms:90000, totalTX:0, tx:0, vpnTotalTX:0, p2pTX:0}); drawChart()');
  assert.equal(grid.children.length, 4);
  assert.equal(new Set(charts.map(c => c.labels[0])).size, 4);
  for (const {lines} of charts) assert.deepEqual(lines, ["#5a83d7", "#087e68"]);
  const rates = () => charts.flatMap(c => c.header.children.slice(1).map(el => el.textContent));
  assert.equal(rates()[0], "发送 0 B/s");
  charts[3].canvas.listeners.pointermove({clientX:232,clientY:50});
  assert.deepEqual(rates(), [91,122,10,20,31,42,50,60].map((n,i) => (i%2 ? "接收 " : "发送 ")+n+" B/s"));
  charts[3].canvas.listeners.pointerleave();
  assert.equal(rates()[0], "发送 0 B/s");
  run('previous.health.vpn.role="server"; $("traffic-source").value="vpn"; renderTrafficScope(); renderChartSeries(chartMetric())');
  assert.equal(elements.get("traffic-source-summary").hidden, true);
  assert.equal(elements.get("traffic-legend").hidden, false);
  assert.equal(grid.hidden, true);
  assert.equal(elements.get("traffic-single").hidden, false);
});

test("VPN diagnostics show per-probe paths, loss and separate TCP status without duplicate requests", async () => {
  const {context,elements}=await page();
  vm.runInContext('state={role:"client",authenticated:true};updateNavigationRole("client")',context);
  assert.equal(elements.get("vpn-diagnostics-nav").hidden,false);
  const el=id=>context.document.getElementById("diagnostic-"+id);
  el("ip").value="10.77.3.2";
  let calls=0;
  context.api=async(path,opts)=>{
    calls++;
    assert.equal(path,"vpn-diagnose");
    assert.deepEqual(JSON.parse(opts.body),{target:"10.77.3.2"});
    return {source:"10.77.1.2",target:"10.77.3.2",samples:[
      {path:"relay",protocol:"quic",rtt_ms:12,hops:["10.77.1.1","10.77.3.1"]},
      {path:"turn",protocol:"quic-datagram",rtt_ms:null},
      {path:"direct",protocol:"dtls-udp",rtt_ms:4},
    ],peer:{tcp_state:"direct",data_transport:"tls-tcp"}};
  };
  const run=()=>el("form").listeners.submit({preventDefault(){}});
  await Promise.all([run(),run()]);
  assert.equal(calls,1);
  assert.equal(el("result").hidden,false);
  assert.equal(el("summary").children[1].children[1].textContent,"8.00 ms");
  assert.equal(el("summary").children[2].children[1].textContent,"33%");
  assert.equal(el("samples").children[0].children[4].textContent,"10.77.1.1 → 10.77.3.1");
  assert.equal(el("samples").children[1].children[3].textContent,"未回应");
  assert.match(el("tcp").textContent,/TLS-TCP/);
  el("ip").listeners.input();
  assert.equal(el("result").hidden,true);
  context.api=async()=>({source:"10.77.1.2",target:"10.77.3.2",samples:[{path:"relay",protocol:"tcp",rtt_ms:null}]});
  await run();
  assert.match(el("status").textContent,/未收到 ICMP 回应/);
  assert.equal(el("summary").children[1].children[1].textContent,"—");
  vm.runInContext('updateNavigationRole("server")',context);
  assert.equal(elements.get("vpn-diagnostics-nav").hidden,true);
});

test("online VPN clients search all pages, ignore stale replies and close only confirmed sessions", async () => {
  const {context,elements} = await page();
  const run = code => vm.runInContext(code,context);
  const get = key => elements.get("online-"+key);
  run('updateNavigationRole("client")');
  assert.equal(elements.get("vpn-online-nav").hidden,true);
  run('state={role:"server",authenticated:true}; updateNavigationRole("server"); $("vpn-online").hidden=false');
  assert.equal(elements.get("vpn-online-nav").hidden,false);
  const item = {id:"first",username:"<admin>",vpn_ip:"10.77.1.2",remote:"192.0.2.1:1010",transport:"quic",connected_at:"2026-12-14T10:00:00Z"};
  const calls=[];
  let stale;
  context.api=async(path,options)=>{
    calls.push([path,options]);
    if (options) return {ok:true};
    if (path.includes("page=2")) return new Promise(resolve=>{stale=resolve;});
    return {total:65,matched:path.endsWith("q=")?65:1,page:1,pages:path.endsWith("q=")?2:1,items:[item]};
  };
  try {
    await run("loadOnlineClients()");
    assert.equal(get("prev").disabled,true);
    assert.equal(get("next").disabled,false);
    const pending=get("next").listeners.click();
    get("query").value="a & b";
    get("query").listeners.input();
    await get("refresh").listeners.click();
    assert.equal(calls.at(-1)[0],"vpn-online?page=1&q=a%20%26%20b");
    stale({total:65,matched:65,page:2,pages:2,items:[]});
    await pending;
    assert.equal(get("page").textContent,"1 / 1");
    const row=get("rows").children[0];
    assert.equal(row.children[0].textContent,"<admin>");
    assert.equal(row.children[3].textContent,"QUIC");
    const click=row.children.at(-1).children[0].listeners.click;
    context.window.confirm=()=>false;
    await click();
    assert.equal(calls.length,3);
    context.window.confirm=()=>true;
    await Promise.all([click(),click()]);
    const actions=calls.filter(([,opts])=>opts);
    assert.equal(actions.length,1);
    assert.equal(actions[0][1].method,"POST");
    assert.deepEqual(JSON.parse(actions[0][1].body),{id:"first"});
  } finally {
    run("stopOnlineClients()");
  }
  assert.equal(get("rows").children.length,0);
  assert.equal(get("query").value,"");
});

test("server VPN accounts paginate by 64 and keep disabled and relay policies independent", async () => {
  const {context,elements}=await page();
  const el=key=>elements.get("vpn-account-"+key);
  const rows=()=>el("list").children;
  const accounts=Array.from({length:129},(_,i)=>({username:"user"+i,disabled:false,no_relay:i===64}));
  context.view={accounts,path:"vpn.json",revision:"one"};
  vm.runInContext('state={role:"server",authenticated:true};renderVPNAccounts(view)',context);
  assert.equal(rows().length,64);
  assert.equal(el("prev").disabled,true);
  el("next").listeners.click();
  assert.equal(el("page").textContent,"2 / 3");
  rows()[0].children[3].children[0].listeners.click();
  assert.equal(rows()[0].children[0].children[1].value,"user64");
  assert.equal(rows()[0].children[3].children[1].checked,true);
  rows()[0].children[2].children[1].checked=true;
  rows()[0].listeners.input();
  context.window.confirm=()=>false;
  el("next").listeners.click();
  assert.equal(el("page").textContent,"2 / 3");
  const calls=[];
  context.api=async(path,opts)=>{
    const req=JSON.parse(opts.body);
    calls.push(req);
    if(req.action==="update") accounts[64].disabled=req.disabled;
    if(req.action==="delete") accounts.pop();
    if(req.action==="create") accounts.push(req);
    return {...context.view,revision:"two"};
  };
  rows()[0].listeners.submit({preventDefault(){}});
  await new Promise(setImmediate);
  assert.equal(calls[0].no_relay,true);
  assert.equal(calls[0].disabled,true);
  assert.equal(el("page").textContent,"2 / 3");
  el("next").listeners.click();
  assert.equal(rows().length,1);
  assert.equal(el("next").disabled,true);
  context.window.confirm=()=>true;
  rows()[0].children[3].children[0].listeners.click();
  rows()[0].children[4].children[2].listeners.click();
  await new Promise(setImmediate);
  assert.equal(el("page").textContent,"2 / 2");
  el("name").value="new-user";
  el("password").value="valid-password";
  el("no-relay").checked=true;
  el("form").listeners.submit({preventDefault(){}});
  await new Promise(setImmediate);
  assert.equal(calls[2].no_relay,true);
  assert.equal(calls[2].disabled,false);
  assert.equal(el("page").textContent,"3 / 3");
  vm.runInContext('state.role="client";renderVPNAccounts(view)',context);
  assert.equal(el("policy").hidden,true);
  assert.equal(el("tools").hidden,true);
});

test("server VPN account search covers all pages and only the chosen account becomes editable", async () => {
  const {context,elements}=await page();
  const el=key=>elements.get("vpn-account-"+key);
  const rows=()=>el("list").children;
  const search=value=>{ el("query").value=value; el("query").listeners.input({}); };
  const accounts=Array.from({length:130},(_,i)=>({username:"User"+i}));
  context.view={accounts,path:"vpn.json",revision:"one"};
  const calls=[];
  context.api=async(path,opts)=>{
    calls.push(JSON.parse(opts.body));
    return {...context.view,revision:"two"};
  };
  vm.runInContext('state={role:"server",authenticated:true};renderVPNAccounts(view)',context);
  assert.ok(rows().every(row=>row.className==="vpn-account-summary"));
  el("next").listeners.click();
  search(" uSeR12 ");
  assert.equal(el("page").textContent,"1 / 1");
  assert.equal(rows().length,11);
  assert.equal(rows()[10].children[0].textContent,"User129");
  rows()[10].children[3].children[0].listeners.click();
  assert.equal(rows().filter(row=>row.listeners.submit).length,1);
  const form=rows()[10];
  form.children[0].children[1].value="Changed";
  form.listeners.input();
  context.window.confirm=()=>false;
  rows()[0].children[3].children[0].listeners.click();
  search("missing");
  assert.equal(el("query").value," uSeR12 ");
  assert.equal(rows()[10],form);
  form.children[4].children[1].listeners.click();
  assert.equal(rows()[10].children[0].textContent,"User129");
  assert.equal(calls.length,0);
  rows()[10].children[3].children[0].listeners.click();
  rows()[10].listeners.submit({preventDefault(){}});
  await new Promise(setImmediate);
  assert.equal(calls.length,1);
  assert.equal(calls[0].username,"User129");
  assert.equal(rows().length,11);
  assert.ok(rows().every(row=>row.className==="vpn-account-summary"));
  search("missing");
  assert.equal(rows().length,0);
  assert.equal(el("empty").hidden,false);
  search("");
  assert.equal(rows().length,64);
  assert.equal(el("empty").hidden,true);
});

test("TURN switch derives state from all listeners and only clears listeners on disable",async()=>{
  const {context}=await page();
  const settings={"vpn-turn-listen":"","vpn-turn-tcp-listen":"127.0.0.1:3478","vpn-turn-tls-listen":"127.0.0.1:5349","vpn-turn-public-ip":"192.0.2.1","vpn-turn-accounts-file":"turn.json"};
  context.options=Object.entries(settings).map(([key,value])=>({key,value,group:"独立 VPN"}));
  vm.runInContext('renderConfigFields(options,{},"server")',context);
  const entries=vm.runInContext('configInputs',context);
  const toggle=entries[0].turnToggle;
  assert.equal(toggle.checked,true);
  const edits=()=>JSON.parse(vm.runInContext('JSON.stringify(configEdits())',context));
  assert.deepEqual(edits(),{});
  toggle.checked=false;toggle.listeners.change();
  assert.ok(entries.every(e=>e.groups.at(-1).hidden));
  assert.deepEqual(edits(),{"vpn-turn-tcp-listen":"","vpn-turn-tls-listen":""});
  toggle.checked=true;toggle.listeners.change();
  assert.deepEqual(edits(),{});
  assert.ok(entries.every(e=>!e.groups.at(-1).hidden));
  vm.runInContext('renderConfigFields(options,{cli_overrides:["vpn-turn-tcp-listen"]},"server");setConfigBusy(false)',context);
  assert.ok(vm.runInContext('configInputs[0].turnToggle.disabled',context));
});

test("TURN starts folded, enabling stages UDP and disabling drops only pending TURN drafts",async()=>{
  const {context}=await optionalServerWizardPage();
  const wizard=vm.runInContext('vpnWizard',context);
  for(const field of [vm.runInContext('configInputs.find(e=>e.key==="vpn-turn-listen")',context),wizard.fields.get("vpn-turn-listen")]){
    const toggle=field.turnToggle;
    assert.equal(toggle.checked,false);
    assert.equal(field.input.value,"");
    toggle.checked=true;toggle.listeners.change();
    assert.equal(field.input.value,"0.0.0.0:8449");
  }
  const choice=wizard.optional[3];
  assert.equal(choice.fields.turn.hidden,false);
  const edits=()=>JSON.parse(vm.runInContext('JSON.stringify(vpnWizardEdits())',context));
  assert.equal(edits()["vpn-turn-listen"],undefined);
  choice.value="configure";choice.listeners.change();
  assert.equal(edits()["vpn-turn-listen"],"0.0.0.0:8449");
  wizard.fields.get("vpn-turn-listen").input.value="";
  assert.throws(edits,/至少需要一个监听地址/);
  wizard.turnToggle.checked=false;wizard.turnToggle.listeners.change();
  assert.equal(choice.fields.turn.hidden,true);
  assert.equal(edits()["vpn-turn-listen"],undefined);
  assert.equal(edits()["vpn-peer-listen"],"0.0.0.0:8446");
});

test("TURN listeners accept sgate addresses on plain Tab in parameters and wizard without saving",async()=>{
  const {context,calls}=await optionalServerWizardPage();
  const examples={"vpn-turn-listen":"0.0.0.0:8449","vpn-turn-tcp-listen":"0.0.0.0:8449","vpn-turn-tls-listen":"0.0.0.0:8450"};
  for(const [key,example] of Object.entries(examples)){
    const field=context.options.find(f=>f.key===key);
    if(field) field.example=example;
    else context.options.push({key,example,value:"",validation:{type:"listen"},group:"独立 VPN"});
  }
  await vm.runInContext('renderConfigFields(options,{},"server");openVPNWizard()',context);
  vm.runInContext('vpnWizard.optional[3].value="configure";vpnWizard.optional[3].listeners.change()',context);
  for(const fields of [vm.runInContext('new Map(configInputs.map(e=>[e.key,e]))',context),vm.runInContext('vpnWizard.fields',context)]){
    const toggle=fields.get("vpn-turn-listen").turnToggle;
    toggle.checked=true;toggle.listeners.change();
    for(const [key,example] of Object.entries(examples)){
      const input=fields.get(key).input;
      input.value="";input.listeners.keydown({key:"Tab",shiftKey:true});assert.equal(input.value,"");
      input.listeners.keydown({key:"Tab"});assert.equal(input.value,example);
      input.value="127.0.0.1:5555";input.listeners.keydown({key:"Tab"});assert.equal(input.value,"127.0.0.1:5555");
      input.value="";input.listeners.keydown({key:"Tab"});
    }
  }
  for(const [key,value] of Object.entries(examples)){
    for(const expr of ["configEdits()","vpnWizardEdits()"])assert.equal(vm.runInContext(expr,context)[key],value);
  }
  assert.equal(calls.some(([path])=>path==="config"),false);
});

for (const portable of [false,true]) test("VPN bundle preview and wizard selection, portable options: " + portable, async () => {
  const {context,elements} = await page();
  const run = code => vm.runInContext(code,context);
  const el = id => context.document.getElementById(id);
  const dialog = el("vpn-bundle"), form = el("bundle-form");
  dialog.showModal = () => dialog.open = true;
  dialog.close = () => { dialog.open = false; dialog.onclose(); };
  dialog.querySelectorAll = el("vpn-wizard").querySelectorAll = () => [];
  form.reset = () => {};
  context.options = [
    {key:"vpn-mode",value:"only",validation:{choices:["disabled","both","only"]}},
    {key:"vpn-server",value:"",validation:{type:"vpn-url"}},
    {key:"vpn-network",value:"10.77.0.0/16"},
    {key:"vpn-key-file",value:""},
    {key:"vpn-tls-ca",value:""},
    {key:"vpn-peer-mode",value:"auto",validation:{choices:["relay","auto"]}},
  ];
  const item = {options:portable?{"vpn-peer-mode":"relay","vpn-mtu":"1360"}:undefined,name:"office",server:"quic://vpn.example:8444/vpn",network:"10.88.0.0/16",username:"alice",fingerprint:"ab".repeat(32),id:"office",account:true,ca:"office.pem"};
  const calls = [];
  context.api = async (path,options) => {
    if (path==="vpn-profiles") return {revision:"one",items:calls.length===2?[item]:[]};
    if (path==="vpn-accounts") return {accounts:[],path:"credentials.json"};
    assert.equal(path,"vpn-bundle");
    const body = JSON.parse(options.body);
    assert.equal(body.revision,"one");
    calls.push(body.action);
    return item;
  };
  run('state={authenticated:true,role:"client"};renderConfigFields(options,{},"client");openVPNWizard()');
  await elements.get("vpn-wizard-next").listeners.click();
  el("wizard-bundle-open").listeners.click();
  el("bundle-file").files = [{size:120,text:async()=>"encrypted"}];
  el("bundle-code").value = "code";
  await form.onsubmit({preventDefault(){}});
  assert.deepEqual(calls,["preview"]);
  assert.match(el("bundle-info").textContent,/alice/);
  assert.equal(run("vpnWizard.selectedProfile"),undefined);
  await form.onsubmit({preventDefault(){}});
  assert.deepEqual(calls,["preview","import"]);
  assert.equal(run("vpnWizard.selectedProfile.id"),"office");
  assert.equal(run('vpnWizard.fields.get("vpn-tls-ca").input.value'),"office.pem");
  assert.equal(run("vpnWizard.step"),portable ? 3 : 1);
  assert.equal(run('vpnWizard.fields.get("vpn-peer-mode").input.value'),portable ? "relay" : "auto");
});

test("VPN export targets one enabled account and keeps the import code out of the download", async () => {
  const {context} = await page();
  const el = id => context.document.getElementById(id);
  const dialog = el("vpn-bundle"), form = el("bundle-form");
  dialog.showModal = () => dialog.open = true;
  dialog.close = () => { dialog.open = false; dialog.onclose(); };
  dialog.querySelectorAll = () => [];
  form.reset = () => {};
  context.Blob = Blob;
  const calls = [], downloads = [];
  context.saveAdminDownload = (blob,name) => downloads.push({blob,name});
  context.api = async (path,opts) => {
    assert.equal(path,"vpn-bundle");
    calls.push(JSON.parse(opts.body));
    return {file:"encrypted",code:"separate-code"};
  };
  vm.runInContext('state={role:"server",authenticated:true};renderVPNAccounts({revision:"rev",accounts:[{username:"alice"},{username:"bob",disabled:true}]})',context);
  const rows = el("vpn-account-list").children;
  assert.equal(rows[1].children[3].children[1].disabled,true);
  rows[0].children[3].children[1].listeners.click();
  const server = el("bundle-server");
  server.placeholder = "quic://vpn.example.com:8444/vpn";
  server.value = "";
  server.listeners.keydown({key:"Tab",shiftKey:true});
  assert.equal(server.value,"");
  server.listeners.keydown({key:"Tab",preventDefault(){assert.fail("Tab should move focus")}});
  assert.equal(server.value,server.placeholder);
  assert.equal(calls.length,0);
  server.value = "quic://vpn.example:8444/vpn";
  server.listeners.keydown({key:"Tab"});
  assert.equal(server.value,"quic://vpn.example:8444/vpn");
  assert.equal(el("bundle-ice-row").hidden,true);
  el("bundle-label").value = "office";
  el("bundle-dns").value = "10.77.1.1";
  el("bundle-peer").value = "auto";
  el("bundle-peer").onchange();
  assert.equal(el("bundle-ice-row").hidden,false);
  assert.equal(el("bundle-peer-skip-row").hidden,false);
  assert.equal(el("bundle-peer-skip").checked,false);
  el("bundle-peer-skip").checked=true;
  el("bundle-peer").value="relay";
  el("bundle-peer").onchange();
  assert.equal(el("bundle-peer-skip-row").hidden,true);
  assert.equal(el("bundle-peer-skip").checked,false);
  el("bundle-peer").value="auto";
  el("bundle-peer").onchange();
  assert.equal(el("bundle-ice-row").open,false);
  assert.match(el("bundle-ice-summary").textContent,/自动（推荐）/);
  await form.onsubmit({preventDefault(){}});
  assert.deepEqual(calls,[{action:"export",username:"alice",revision:"rev",server:"quic://vpn.example:8444/vpn",
    name:"office",options:{"vpn-peer-mode":"auto","vpn-ice-policy":"all","vpn-mtu":"1280","vpn-dns":"10.77.1.1"}}]);
  assert.equal(await downloads[0].blob.text(),"encrypted");
  assert.equal(downloads[0].name,"sgate-alice.sgate");
  assert.equal(el("bundle-secret").value,"separate-code");
  dialog.close();
  assert.equal(el("bundle-secret").value,"");
  rows[0].children[3].children[1].listeners.click();
  el("bundle-peer").value="auto";
  el("bundle-peer").onchange();
  el("bundle-peer-skip").checked=true;
  const sample=el("bundle-ice-json").textContent;
  el("bundle-ice-file").files=[{name:"ice.json",size:sample.length,text:async()=>sample}];
  el("bundle-ice-file").onchange();
  assert.equal(el("bundle-ice-name").textContent,"ice.json");
  await form.onsubmit({preventDefault(){}});
  assert.equal(calls[1].ice,sample);
  assert.equal(calls[1].peer_skip_verify,true);
  dialog.close();
});

test("VPN server list imports once and refreshes without applying or switching", async () => {
  const {context} = await page();
  const el = id => context.document.getElementById(id);
  const dialog = el("vpn-bundle"), form = el("bundle-form");
  dialog.showModal = () => dialog.open = true;
  dialog.close = () => { dialog.open = false; dialog.onclose(); };
  dialog.querySelectorAll = el("vpn-profiles").querySelectorAll = () => [];
  form.reset = () => {};
  const calls = [];
  context.api = async (path,opts) => {
    calls.push(path);
    if (path === "vpn-profiles") return {revision:"two",items:[{id:"p",name:"office",server:"quic://vpn.example:8444/vpn",network:"10.77.0.0/16", options:{"vpn-peer-mode":"auto"}}]};
    assert.equal(path,"vpn-bundle");
    assert.deepEqual(JSON.parse(opts.body), {action:"import",file:"encrypted",code:"code",revision:"one",name:""});
    return {id:"p",name:"office"};
  };
  vm.runInContext('state={authenticated:true,role:"client"};profileRevision="one"',context);
  el("profile-import").listeners.click();
  el("bundle-file").files=[{size:120,text:async()=>"encrypted"}];
  el("bundle-code").value="code";
  const submit=()=>form.onsubmit({preventDefault(){}});
  await Promise.all([submit(),submit()]);
  assert.deepEqual(calls,["vpn-bundle","vpn-profiles"]);
  assert.equal(el("profile-list").children.length,1);
  assert.equal(dialog.open,false);
  assert.match(el("profile-status").textContent,/office/);
});

test("quick import requires explicit consent for P2P testing packages", async () => {
  const {context}=await page();
  const el=id=>context.document.getElementById(id);
  const dialog=el("vpn-bundle"), form=el("bundle-form");
  dialog.showModal=()=>dialog.open=true;
  dialog.close=()=>{dialog.open=false;dialog.onclose();};
  dialog.querySelectorAll=el("vpn-profiles").querySelectorAll=()=>[];
  form.reset=()=>{};
  const calls=[];
  context.api=async (path,opts)=>{
    if(path==="vpn-profiles")return {revision:"two",items:[]};
    const body=JSON.parse(opts.body);
    calls.push(body.action);
    if(body.action==="preview")return {server:"quic://vpn.example:8444/vpn",name:"office",peer_skip_verify:true};
    assert.equal(body.confirm_peer_skip,true);
    return {name:"office"};
  };
  vm.runInContext('state={authenticated:true,role:"client"};profileRevision="one"',context);
  el("profile-import").listeners.click();
  el("bundle-file").files=[{size:120,text:async()=>"sgate-vpn-v3.example"}];
  el("bundle-code").value="code";
  const submit=()=>form.onsubmit({preventDefault(){}});
  await submit();
  assert.equal(el("bundle-confirm-row").hidden,false);
  await submit();
  assert.deepEqual(calls,["preview"]);
  el("bundle-confirm-skip").checked=true;
  await submit();
  assert.deepEqual(calls,["preview","import"]);
  assert.equal(dialog.open,false);
});

test("server wizard generates both TLS paths once and validates the draft before continuing", async () => {
  const {context, elements} = await optionalServerWizardPage();
  const run = source => vm.runInContext(source,context);
  context.options.push(...["vpn-tls-cert","vpn-tls-key"].map(key=>({key,value:"",group:"独立 VPN"})));
  run('renderConfigFields(options,{},"server")');
  const calls = [];
  let finish;
  context.api = async (path, options) => {
    if (path === "vpn-server-files") return {"vpn-tls-cert":{path:""},"vpn-tls-key":{path:""}};
    if (path === "vpn-accounts") return {accounts:[],revision:"a"};
    calls.push([path,JSON.parse(options.body)]);
    if (path === "vpn-test-certificate") return new Promise(resolve=>finish=resolve);
    if (path === "vpn-server-validate") return {ok:true};
    throw new Error(path);
  };
  await run('openVPNWizard()');
  const gen = run('vpnWizard.testCertificate');
  assert.equal(gen.panel.open,true);
  assert.equal(gen.button.disabled,false);
  await gen.button.listeners.click();
  assert.equal(calls.length,0);
  gen.host.value = "vpn.example.com";
  gen.expires.value = "2001-03-01T12:00";
  await gen.button.listeners.click();
  assert.equal(calls.length,0);
  gen.expires.value = "2099-01-02T08:17";
  const pending = gen.button.listeners.click();
  assert.equal(elements.get("vpn-wizard-next").disabled,true);
  await gen.button.listeners.click();
  assert.deepEqual(calls,[["vpn-test-certificate",{host:"vpn.example.com",expires:new Date(gen.expires.value).toISOString(),revision:"v1"}]]);
  finish({host:gen.host.value,files:{"vpn-tls-cert":{path:"/srv/new.pem",revision:"c"},"vpn-tls-key":{path:"/srv/new.key",revision:"k"}}});
  await pending;
  assert.equal(elements.get("vpn-wizard-next").disabled,false);
  assert.equal(run("vpnWizard.step"),0);
  await elements.get("vpn-wizard-next").listeners.click();
  assert.equal(run("vpnWizard.step"),1);
  assert.equal(calls[1][0],"vpn-server-validate");
  assert.equal(calls[1][1].fields["vpn-tls-cert"],"/srv/new.pem");
  assert.equal(calls[1][1].fields["vpn-tls-key"],"/srv/new.key");
});
