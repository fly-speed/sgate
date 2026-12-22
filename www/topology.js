// Four mirrored cloud regions. Each has one leaf and two trusted relays.
(() => {
  const nodes = [];
  const links = [];
  const map = $('#map');
  const origin = $('#origin');
  const target = $('#target');
  const outage = $('#outage');
  const roles = english ? [null, 'Relay 1', 'Relay 2'] : [null, '中继 1', '中继 2'];
  const positions = [[12, 27], [35, 16], [35, 38]];
  const services = english ? ['Store', 'Orders', 'Database', 'Reports'] : ['商城', '订单', '数据库', '报表'];
  for (let group = 0; group < 4; group++) {
    const base = group * 3;
    positions.forEach(([x, y], role) => {
      const id = base + role;
      const code = 'ABCD'[group] + (role + 1);
      const name = role ? roles[role] : services[group];
      const ip = '10.77.' + (group * 10 + role + 1) + '.1';
      const label = clouds[group][0] + ' · ' + code;
      const button = document.createElement('button');
      button.className = 'vertex' + (role ? ' relay' : '');
      button.title = label + ' · ' + name + ' · ' + ip;
      button.setAttribute('aria-label', button.title);
      button.innerHTML = `<span>${code}<small>${name}</small></span><code>${ip}</code>`;
      const left = group % 2 ? 100 - x : x;
      const top = group >= 2 ? 100 - y : y;
      button.style.left = left + '%';
      button.style.top = top + '%';
      button.onclick = () => {
        if (id === (pickSource ? end : start)) {
          [start, end] = [end, start];
        } else if (pickSource) start = id;
        else end = id;
        pickSource = !pickSource;
        update();
      };
      map.append(button);
      nodes.push({button, code, ip, relay: Boolean(role), x:left * 10, y:top * 5});
      for (const select of [origin, target]) select.add(new Option(label, id));
    });
    links.push([base,base+1], [base,base+2], [base+1,base+2]);
  }
  links.push([1,4], [2,5], [7,10], [8,11], [2,8], [5,11], [2,11], [5,8]);
  const lines = links.map(([a,b]) => {
    const line = document.createElementNS('http://www.w3.org/2000/svg','path');
    $('#edges').append(line);
    return line;
  });
  let start = 0, end = 9, disabled = -1, pickSource = true;
  const congestion = $('#congestion');
  let congested = -1;
  // Resolve equal-cost paths in the same direction for both endpoints.
  function route() {
    const source = Math.min(start,end), destination = Math.max(start,end);
    const queue = [{path:[source], cost:0}];
    const seen = new Set();
    while (queue.length) {
      queue.sort((a,b) => a.cost - b.cost);
      const {path,cost} = queue.shift();
      const current = path[path.length-1];
      if (current === destination) return start === source ? path : path.reverse();
      if (seen.has(current) || (current !== source && !nodes[current].relay)) continue;
      seen.add(current);
      links.forEach(([a,b], index) => {
        if (index === disabled || (a !== current && b !== current)) return;
        const next = current === a ? b : a;
        if (!seen.has(next)) queue.push({path:[...path,next], cost:cost+(index === congested ? 6 : 1)});
      });
    }
    return [];
  }
  const code = id => nodes[id].code;
  function update() {
    origin.value = start;
    target.value = end;
    for (const select of [origin,target]) {
      for (const option of select.options) option.disabled = +option.value === (select === origin ? end : start);
    }
    const path = route();
    nodes.forEach(({button}, i) => {
      button.classList.toggle('chosen', i === start || i === end);
      button.classList.toggle('via', path.includes(i));
      button.setAttribute('aria-pressed', i === start || i === end);
    });
    links.forEach(([a,b], i) => {
      const ia = path.indexOf(a), ib = path.indexOf(b);
      const active = ia >= 0 && ib >= 0 && Math.abs(ia-ib) === 1;
      const [from,to] = ia > ib ? [nodes[b], nodes[a]] : [nodes[a],nodes[b]];
      const line = lines[i];
      line.setAttribute('d',`M${from.x} ${from.y}L${to.x} ${to.y}`);
      line.setAttribute('class', disabled === i ? 'broken' : i === congested ? 'congested' : active ? 'traffic' : '');
      if (active) line.parentNode.append(line);
    });
    const down = disabled !== -1;
    congestion.textContent = congested >= 0 ? label('解除拥塞', 'Clear congestion') : label('模拟拥塞', 'Add congestion');
    congestion.setAttribute('aria-pressed', congested >= 0);
    outage.setAttribute('aria-pressed', down);
    outage.textContent = down ? label('恢复链路', 'Restore link') : label('模拟链路中断', 'Break link');
    $('#hops').textContent = path.length === 2 ? label('节点直连', 'Direct link') : label(
      (path.length-1) + ' 跳 · ' + (path.length-2) + ' 个中继',
      `${path.length-1} hops · ${path.length-2} ${path.length === 3 ? 'relay' : 'relays'}`);
    $('#itinerary').textContent = path.map(code).join(' → ');
    $('#explain').textContent = (down ? links[disabled].map(code).join(' ↔ ') + label(' 已中断，图中显示当前可用路径。', ' is offline. Showing the available route. ') : '') +
      (congested >= 0 ? links[congested].map(code).join(' ↔ ') + label(' 拥塞，优先选择总开销较低的路径。', ' is congested. Showing the lowest-cost route. ') : '') +
      nodes[start].ip + ' → ' + nodes[end].ip + label(
        '。点击图中节点选择' + (pickSource ? '起点。' : '终点。'),
        '. Select a node to set the ' + (pickSource ? 'source.' : 'destination.'));
  }
  origin.onchange = () => { start = +origin.value; pickSource = false; update(); };
  target.onchange = () => { end = +target.value; pickSource = true; update(); };
  function middleLink() {
    const path = route();
    const middle = Math.floor((path.length-1)/2);
    return links.findIndex(pair => pair.includes(path[middle]) && pair.includes(path[middle+1]));
  }
  // Each scenario starts with the original healthy path.
  outage.onclick = () => {
    congested = -1;
    disabled = disabled >= 0 ? -1 : middleLink();
    update();
  };
  congestion.onclick = () => {
    disabled = -1;
    congested = congested >= 0 ? -1 : middleLink();
    update();
  };
  $('#reset-map').onclick = () => {
    start = 0; end = 9; disabled = congested = -1; pickSource = true; update();
  };
  update();
})();
