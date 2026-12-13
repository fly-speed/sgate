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
  for (const link of nav.children) link.classList.toggle('active', link.hash === '#' + current?.id);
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
   '客户端先连接服务端。访问者连接服务端的反向端口后，请求经已有隧道到达客户端，再由客户端连接内网目标。','reverse'],
  [['居家笔记本','10.77.0.2'],['VPN 服务端','10.77.0.1'],['办公室工作站','10.77.0.3'],
   '以虚拟子网 10.77.0.0/24 为例，笔记本访问工作站的 VPN 地址时，系统按路由将 IP 包交给虚拟网卡。服务端开启客户端互访后即可在两端之间转发。','vpn']
];
tabs('#mode', index => {
  const mode = modes[index];
  $('#flow').innerHTML = mode.slice(0,3).map(([title, value]) =>
    `<div>${title}<span>${value}</span></div>`).join('<svg aria-hidden="true"><use href="#arrow"/></svg>');
  $('#detail').textContent = mode[3];
  $('#more').href = 'docs.html#' + mode[4];
});
tabs('#screen', index => {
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
