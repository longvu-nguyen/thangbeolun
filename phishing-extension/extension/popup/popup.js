// =============================================
// PhishGuard Pro - Popup Script
// =============================================

const DEFAULT_SETTINGS = {
  autoScan: true,
  notifications: true,
  linkCheck: true,
  toolbar: true,
  aiServer: true
};

// Load stats
chrome.runtime.sendMessage({ action: 'getStats' }, (res) => {
  if (res?.data) {
    const stats = res.data;
    animateCount('stat-total', stats.totalScanned || 0);
    animateCount('stat-threats', (stats.phishingFound || 0) + (stats.suspiciousFound || 0));
    animateCount('stat-safe', stats.safeFound || 0);
  }
});

// Load settings
chrome.storage.local.get(['settings', 'scanHistory'], (result) => {
  const settings = result.settings || DEFAULT_SETTINGS;
  
  // Apply toggles
  document.querySelectorAll('[data-feature]').forEach(toggle => {
    const feature = toggle.dataset.feature;
    if (settings[feature] === false) {
      toggle.classList.remove('active');
    }
  });

  // Render history
  if (result.scanHistory?.length > 0) {
    renderHistory(result.scanHistory.slice(-8).reverse());
  }
});

function toggleFeature(btn) {
  btn.classList.toggle('active');
  const feature = btn.dataset.feature;
  
  chrome.storage.local.get(['settings'], (result) => {
    const settings = result.settings || DEFAULT_SETTINGS;
    settings[feature] = btn.classList.contains('active');
    chrome.storage.local.set({ settings });
  });
}

function renderHistory(history) {
  const container = document.getElementById('history-list');
  const dotColors = { SAFE: '#00C853', SUSPICIOUS: '#FF6D00', PHISHING: '#FF1744' };
  
  container.innerHTML = history.map(item => `
    <div class="history-item">
      <div class="history-dot" style="background:${dotColors[item.riskLevel] || '#00C853'}"></div>
      <span class="history-text">${escapeHtml(item.subject || 'Không có tiêu đề')}</span>
      <span class="history-time">${formatTime(item.timestamp)}</span>
    </div>
  `).join('');
}

function animateCount(id, target) {
  const el = document.getElementById(id);
  if (!el) return;
  
  let current = 0;
  const increment = Math.ceil(target / 20);
  const interval = setInterval(() => {
    current = Math.min(current + increment, target);
    el.textContent = current;
    el.classList.add('count-animate');
    if (current >= target) clearInterval(interval);
  }, 50);
}

function openSettings() {
  chrome.tabs.create({ url: chrome.runtime.getURL('options.html') });
}

function viewReport() {
  chrome.tabs.create({ url: chrome.runtime.getURL('report.html') });
}

function clearCache() {
  chrome.storage.local.remove(['scanCache', 'scanHistory'], () => {
    const btn = event.target;
    btn.textContent = '✅ Đã xóa!';
    setTimeout(() => btn.textContent = '🗑️ Xóa Cache', 2000);
  });
}

function openGmail() {
  chrome.tabs.create({ url: 'https://mail.google.com' });
}

function formatTime(timestamp) {
  if (!timestamp) return '';
  const d = new Date(timestamp);
  const now = new Date();
  const diff = (now - d) / 1000;
  if (diff < 60) return 'Vừa xong';
  if (diff < 3600) return `${Math.floor(diff/60)}p`;
  if (diff < 86400) return `${Math.floor(diff/3600)}g`;
  return d.toLocaleDateString('vi-VN');
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}
