let activeJobId = null;
let pollInterval = null;

function initCaptureModal() {
  const modalHTML = `
  <div id="capture-modal" class="hidden fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center">
    <div class="bg-slate-900 border border-slate-700 rounded-xl shadow-2xl p-6 max-w-3xl w-full mx-4 flex flex-col max-h-[90vh]">
      <div class="flex justify-between items-center mb-4">
        <h2 class="text-lg font-bold text-slate-100 flex items-center gap-2">
          <span class="animate-pulse text-red-500">🔴</span> Live PCAP Capture
        </h2>
        <button id="capture-close" class="text-slate-400 hover:text-white">&times;</button>
      </div>
      
      <div id="capture-setup" class="space-y-4">
        <p class="text-sm text-slate-400">Starte einen <span class="font-mono text-cyan-400">tcpdump</span> und speichere ihn als herunterladbare PCAP-Datei (kompatibel mit Wireshark).</p>
        
        <div class="flex items-center gap-4">
          <label class="text-sm text-slate-300">Dauer:</label>
          <select id="capture-duration" class="bg-slate-800 text-slate-100 border border-slate-700 rounded px-2 py-1 w-48">
            <option value="10">10 Sekunden</option>
            <option value="30" selected>30 Sekunden</option>
            <option value="60">60 Sekunden</option>
            <option value="120">120 Sekunden</option>
            <option value="0" class="font-bold text-yellow-400">Endlos (Hintergrund)</option>
          </select>
        </div>
        
        <button id="capture-start-btn" class="w-full bg-red-600 hover:bg-red-500 text-white font-bold py-2 rounded transition-colors">Capture Starten</button>
        
        <hr class="border-slate-700 my-4" />
        <h3 class="text-md font-bold text-slate-300">Aktive Captures (Hintergrund)</h3>
        <div id="active-captures-list" class="space-y-2 max-h-48 overflow-y-auto">
          <p class="text-slate-500 text-sm">Keine aktiven Captures...</p>
        </div>
      </div>
      
      <div id="capture-progress" class="hidden space-y-4 text-center py-8">
        <div class="w-12 h-12 border-4 border-slate-700 border-t-red-500 rounded-full animate-spin mx-auto"></div>
        <p id="capture-status-text" class="text-slate-300">Capture läuft...</p>
      </div>
      
      <div id="capture-result" class="hidden space-y-4 flex-1 overflow-hidden flex flex-col">
        <div class="flex-1 bg-slate-950 rounded border border-slate-800 overflow-y-auto min-h-[300px]">
          <table class="w-full text-xs text-left">
            <thead class="sticky top-0 bg-slate-900 text-slate-400 uppercase border-b border-slate-700">
              <tr><th class="px-2 py-1">Time</th><th class="px-2 py-1">Source</th><th class="px-2 py-1">Destination</th><th class="px-2 py-1">Protocol</th><th class="px-2 py-1 text-right">Len</th></tr>
            </thead>
            <tbody id="capture-preview-body"></tbody>
          </table>
        </div>
        <a id="capture-download-btn" href="#" class="block text-center w-full bg-cyan-700 hover:bg-cyan-600 text-white font-bold py-2 rounded transition-colors">
          ⬇️ PCAP Herunterladen (Wireshark)
        </a>
        <button id="capture-back-btn" class="block text-center w-full bg-slate-700 hover:bg-slate-600 text-white font-bold py-2 rounded transition-colors">
          Zurück zur Übersicht
        </button>
      </div>
    </div>
  </div>`;
  
  document.body.insertAdjacentHTML('beforeend', modalHTML);
  
  document.getElementById('capture-close').addEventListener('click', closeCaptureModal);
  document.getElementById('capture-start-btn').addEventListener('click', startCapture);
  document.getElementById('capture-back-btn').addEventListener('click', () => {
    document.getElementById('capture-result').classList.add('hidden');
    document.getElementById('capture-setup').classList.remove('hidden');
    loadActiveCaptures();
  });
}

async function loadActiveCaptures() {
  try {
    const res = await fetch('/api/capture/list');
    const data = await res.json();
    const list = document.getElementById('active-captures-list');
    
    if (!data.jobs || data.jobs.length === 0) {
      list.innerHTML = '<p class="text-slate-500 text-sm">Keine aktiven Captures...</p>';
      return;
    }
    
    list.innerHTML = data.jobs.map(j => `
      <div class="flex items-center justify-between bg-slate-800 p-2 rounded border border-slate-700">
        <div>
          <span class="font-bold text-slate-200">${j.target}</span> 
          <span class="text-xs text-slate-400 ml-2">Status: <span class="${j.status === 'capturing' ? 'text-green-400' : 'text-slate-400'}">${j.status}</span></span>
          <div class="text-xs text-slate-500">Laufzeit: ${j.elapsed}s | Typ: ${j.duration === 0 ? 'Endlos' : j.duration + 's'}</div>
        </div>
        <div class="flex gap-2">
          ${j.status === 'capturing' ? `<button onclick="stopCaptureJob('${j.job_id}')" class="bg-red-900/50 hover:bg-red-600 text-red-200 hover:text-white px-2 py-1 rounded text-xs border border-red-700">Stop</button>` : ''}
          ${j.status === 'done' || j.status === 'error' ? `
            <button onclick="viewCaptureJob('${j.job_id}')" class="bg-blue-900/50 hover:bg-blue-600 text-blue-200 hover:text-white px-2 py-1 rounded text-xs border border-blue-700">View</button>
            <a href="/api/capture/download/${j.job_id}" class="bg-cyan-900/50 hover:bg-cyan-600 text-cyan-200 hover:text-white px-2 py-1 rounded text-xs border border-cyan-700">DL</a>
            <button onclick="deleteCaptureJob('${j.job_id}')" class="bg-slate-900/50 hover:bg-red-600 text-slate-300 hover:text-white px-2 py-1 rounded text-xs border border-slate-700 hover:border-red-700">Löschen</button>
          ` : ''}
        </div>
      </div>
    `).join('');
  } catch (err) {
    console.error(err);
  }
}

window.stopCaptureJob = async function(jobId) {
  await fetch(`/api/capture/stop/${jobId}`, { method: 'POST' });
  loadActiveCaptures();
}

window.deleteCaptureJob = async function(jobId) {
  if (confirm('Diesen Capture wirklich löschen?')) {
    await fetch(`/api/capture/${jobId}`, { method: 'DELETE' });
    loadActiveCaptures();
  }
}

window.viewCaptureJob = function(jobId) {
  activeJobId = jobId;
  showCaptureResult();
}

function openCaptureModal(target, isCountry) {
  if (!document.getElementById('capture-modal')) initCaptureModal();
  
  window.captureTarget = target;
  window.captureIsCountry = isCountry;
  
  document.getElementById('capture-setup').classList.remove('hidden');
  document.getElementById('capture-progress').classList.add('hidden');
  document.getElementById('capture-result').classList.add('hidden');
  document.getElementById('capture-modal').classList.remove('hidden');
  
  loadActiveCaptures();
}

function closeCaptureModal() {
  document.getElementById('capture-modal').classList.add('hidden');
  if (pollInterval) clearInterval(pollInterval);
  activeJobId = null;
}

async function startCapture() {
  const duration = parseInt(document.getElementById('capture-duration').value) || 0;
  
  document.getElementById('capture-setup').classList.add('hidden');
  document.getElementById('capture-progress').classList.remove('hidden');
  document.getElementById('capture-status-text').textContent = duration === 0 ? 'Capture läuft (Endlos im Hintergrund)...' : 'Capture läuft...';
  
  try {
    const res = await fetch(`/api/capture/start?target=${window.captureTarget}&is_country=${window.captureIsCountry ? 'true' : 'false'}&duration=${duration}`, { method: 'POST' });
    const data = await res.json();
    if (data.job_id) {
      activeJobId = data.job_id;
      
      if (duration === 0) {
        // For infinite duration, just let it run and go back to overview
        setTimeout(() => {
          document.getElementById('capture-progress').classList.add('hidden');
          document.getElementById('capture-setup').classList.remove('hidden');
          loadActiveCaptures();
        }, 1500);
      } else {
        pollInterval = setInterval(pollCaptureStatus, 1000);
      }
    } else {
      throw new Error("Kein Job zurückgegeben");
    }
  } catch (err) {
    alert("Fehler beim Starten: " + err);
    closeCaptureModal();
  }
}

async function pollCaptureStatus() {
  if (!activeJobId) return;
  try {
    const res = await fetch(`/api/capture/status/${activeJobId}`);
    const data = await res.json();
    
    if (data.status === 'done') {
      clearInterval(pollInterval);
      showCaptureResult();
    } else if (data.status === 'error') {
      clearInterval(pollInterval);
      alert('Fehler: ' + data.error);
      closeCaptureModal();
    } else {
      let rem = Math.max(0, data.duration - data.elapsed);
      document.getElementById('capture-status-text').textContent = `Capture läuft... ${rem}s verbleibend`;
    }
  } catch (err) {
    console.error(err);
  }
}

async function showCaptureResult() {
  document.getElementById('capture-setup').classList.add('hidden');
  document.getElementById('capture-progress').classList.add('hidden');
  document.getElementById('capture-result').classList.remove('hidden');
  
  document.getElementById('capture-download-btn').href = `/api/capture/download/${activeJobId}`;
  
  try {
    const res = await fetch(`/api/capture/view/${activeJobId}`);
    const data = await res.json();
    
    const tbody = document.getElementById('capture-preview-body');
    if (!data.packets || data.packets.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="px-2 py-4 text-center text-slate-500">Keine Pakete (oder Filter leer)</td></tr>';
    } else {
      tbody.innerHTML = data.packets.map(p => {
        let ts = new Date(p.time * 1000).toISOString().substr(11, 12);
        return `<tr class="border-b border-slate-800/50 hover:bg-slate-800">
          <td class="px-2 py-1 font-mono text-slate-400">${ts}</td>
          <td class="px-2 py-1 font-mono text-emerald-400">${p.src}</td>
          <td class="px-2 py-1 font-mono text-cyan-400">${p.dst}</td>
          <td class="px-2 py-1 text-slate-300">${p.proto}</td>
          <td class="px-2 py-1 font-mono text-right">${p.length}</td>
        </tr>`;
      }).join('');
    }
  } catch (err) {
    console.error(err);
  }
}
