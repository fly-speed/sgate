const $ = selector => document.querySelector(selector);
const nav = $('#nav');
function menu(open) {
  nav.classList.toggle('open', open);
  $('#menu').setAttribute('aria-expanded', open);
}
$('#menu').onclick = () => menu(!nav.classList.contains('open'));
document.addEventListener('click', e => { if (!e.target.closest('#menu')) menu(false); });
document.addEventListener('keydown', e => { if (e.key === 'Escape') menu(false); });
const sections = [...document.querySelectorAll('section')];
function highlight() {
  const current = sections.filter(s => s.getBoundingClientRect().top <= 115).pop();
  const sectionId = current?.id === 'client-topology' ? 'paths' : current?.id;
  for (const link of nav.children) link.classList.toggle('active', link.hash === '#' + sectionId);
}
window.addEventListener('scroll', highlight, {passive:true});
highlight();

function tabs(id, render) {
  const buttons = [...$(id).children];
  buttons.forEach((button, index) => button.onclick = () => {
    buttons.forEach(b => b.setAttribute('aria-pressed', b === button));
    render(index);
  });
  buttons[0].click();
}
const modes = [
  [['本地映射端口','127.0.0.1:9000'],['sgate 服务端','127.0.0.1:8081'],['目标服务','127.0.0.1:8080'],
   '以单机测试为例，应用连接 9000 端口，客户端把 TCP 连接送到服务端，再由服务端访问 8080 端口上的 Web 服务。整个过程无需修改系统路由。','proxy'],
  [['服务端监听端口','TCP'],['已授权客户端','sgate-client'],['内网服务','SSH / Web'],
   '客户端先连接服务端。访问者连接服务端的反向端口后，请求经已有隧道到达客户端，再由客户端连接内网目标。','reverse']
];
tabs('#mode', index => {
  const mode = modes[index];
  $('#flow').innerHTML = mode.slice(0,3).map(([title, value]) =>
    `<div>${title}<span>${value}</span></div>`).join('<svg aria-hidden="true"><use href="#arrow"/></svg>');
  $('#detail').textContent = mode[3];
  $('#more').href = 'docs.html#' + mode[4];
});
const clientPaths = [
  ['vpn', 'Windows → VPN 服务端 → Ubuntu', '服务端开启客户端互访后，通过两端已有的 VPN 隧道转发文件。两台设备无需建立直接连接。'],
  ['p2p', 'Windows → Ubuntu', '服务端协助双方交换连接信息。直连建立后，文件数据直接在设备之间传输，双方仍保持 VPN 连接。'],
  ['turn', 'Windows → TURN 中继 → Ubuntu', '直连受阻时，ICE 可以选用 TURN 地址。TURN 转发两端之间的加密数据，VPN 连接仍然保留。']
];
tabs('#client-mode', index => {
  const [path, route, detail] = clientPaths[index];
  $('#client-diagram').dataset.path = path;
  $('#peer-route').textContent = route;
  $('#peer-detail').textContent = detail;
  $('#peer-guide').href = 'docs.html#' + path;
});
tabs('#screen', index => {
  $('#admin-detail').textContent = index
    ? '服务端 · 按账号或 IP 查找在线客户端，断开指定会话，或在账号页禁用账号、限制中转。'
    : '客户端 · 在向导中选择 VPN 服务器，按需开启 P2P。用网络诊断查看两台设备间的实际路径。';
  const file = 'sgate-' + (index ? 'server' : 'client') + '-overview.png';
  $('#preview').href = file;
  $('#preview img').src = file;
  $('#preview img').alt = (index ? '服务端' : '客户端') + '实时概览，点击查看原图';
});
const clouds = [
  ['阿里云', 'ali', '作为三条组网链路的接收端，转发其他节点之间的流量。在这个示例中，订单和报表都经由这个节点交换数据。'],
  ['百度云', 'baidu', '订单 API 通过 10.77.3.1 连接腾讯云数据库，通过 10.77.4.1 访问报表。对外提供 API 时仍可使用原有公网地址。'],
  ['腾讯云', 'tencent', '数据库只向内网中的订单服务提供查询和写入接口，无需将数据库端口开放到公网。'],
  ['火山引擎', 'volc', '报表容器通过宿主机的内网地址提供服务。订单系统可以请求当天的销售汇总，无需知道容器内部地址。']
];
tabs('#clouds', index => {
  const [cloud, id, description] = clouds[index];
  $('#cloud-title').textContent = cloud + ' · 10.77.' + (index + 1) + '.0/24';
  $('#cloud-description').textContent = description;
});
