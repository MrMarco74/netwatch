function humanBytes(n) {
  if (n === null || n === undefined) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return n.toFixed(1) + ' ' + units[i];
}

function humanBitrate(kbps) {
  if (kbps === null || kbps === undefined) return '-';
  if (kbps < 1000) return kbps.toFixed(kbps < 10 ? 2 : 1) + ' Kbps';
  return (kbps / 1000).toFixed(2) + ' Mbps';
}

function nodeSize(bytes, maxBytes) {
  if (maxBytes <= 0) return 20;
  const scale = Math.log10(bytes + 1) / Math.log10(maxBytes + 1);
  return 15 + scale * 45;
}

function edgeWidth(bytes, maxBytes) {
  if (maxBytes <= 0) return 1;
  const scale = Math.log10(bytes + 1) / Math.log10(maxBytes + 1);
  return 1 + scale * 8;
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

document.addEventListener("DOMContentLoaded", () => {
  setupCustomRange();
});

function setupCustomRange() {
  const rangeSel = document.getElementById('range');
  const startInp = document.getElementById('custom-start');
  const endInp = document.getElementById('custom-end');
  const sep = document.getElementById('custom-separator');
  if (!rangeSel || !startInp) return;
  
  const toggle = () => {
    const isCustom = rangeSel.value === 'custom';
    startInp.classList.toggle('hidden', !isCustom);
    endInp.classList.toggle('hidden', !isCustom);
    sep.classList.toggle('hidden', !isCustom);
    if (isCustom && !startInp.value) {
       const now = new Date();
       const yesterday = new Date(now.getTime() - 86400000);
       const fmt = d => new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
       startInp.value = fmt(yesterday);
       endInp.value = fmt(now);
    }
  };
  rangeSel.addEventListener('change', toggle);
  
  const refreshBtn = document.getElementById('refresh');
  startInp.addEventListener('change', () => { if(refreshBtn) refreshBtn.click(); });
  endInp.addEventListener('change', () => { if(refreshBtn) refreshBtn.click(); });
  
  toggle();
}

function getTimeParams() {
  const range = document.getElementById('range');
  if (!range) return 'range=1h';
  const val = range.value;
  let timeParams = `range=${val}`;
  if (val === 'custom') {
    const startObj = new Date(document.getElementById('custom-start').value);
    const endObj = new Date(document.getElementById('custom-end').value);
    if (!isNaN(startObj)) timeParams += `&start=${Math.floor(startObj.getTime()/1000)}`;
    if (!isNaN(endObj)) timeParams += `&end=${Math.floor(endObj.getTime()/1000)}`;
  }
  return timeParams;
}
