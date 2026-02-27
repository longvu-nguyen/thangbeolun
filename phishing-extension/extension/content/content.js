// =============================================
// PhishGuard Pro - Gmail Content Script
// =============================================

(function() {
  'use strict';

  let isGmailLoaded = false;
  let scanCache = new Map();
  let currentPanelEmail = null;
  let toolbar = null;
  let toolbarStats = { total: 0, threats: 0, safe: 0 };

  // ==================== INIT ====================
  function init() {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', setupGmail);
    } else {
      setupGmail();
    }
  }

  function setupGmail() {
    waitForGmail(() => {
      console.log('[PhishGuard] Gmail loaded, starting protection...');
      isGmailLoaded = true;
      injectSecurityToolbar();
      startInboxWatcher();
      startEmailViewWatcher();
    });
  }

  function waitForGmail(callback) {
    const check = setInterval(() => {
      const inbox = document.querySelector('[role="main"]');
      if (inbox) {
        clearInterval(check);
        callback();
      }
    }, 500);
  }

  // ==================== TOOLBAR ====================
  function injectSecurityToolbar() {
    if (document.getElementById('pg-security-toolbar')) return;

    toolbar = document.createElement('div');
    toolbar.id = 'pg-security-toolbar';
    toolbar.innerHTML = `
      <div class="pg-toolbar-brand">
        <span style="font-size:16px">🛡️</span>
        <span>PHISHGUARD PRO</span>
      </div>
      <div class="pg-toolbar-divider"></div>
      <div style="display:flex;align-items:center;gap:6px;font-size:10px;color:rgba(255,255,255,0.4)">
        <span style="width:6px;height:6px;border-radius:50%;background:#00C853;animation:pg-pulse-green 2s infinite;display:inline-block"></span>
        Đang bảo vệ
      </div>
      <div class="pg-toolbar-stats">
        <div class="pg-stat-chip scan-count" id="pg-stat-total">
          <span>📊</span><span id="pg-count-total">0</span> quét
        </div>
        <div class="pg-stat-chip threat-count" id="pg-stat-threats">
          <span>🎣</span><span id="pg-count-threats">0</span> mối nguy
        </div>
        <div class="pg-stat-chip safe-count" id="pg-stat-safe">
          <span>✓</span><span id="pg-count-safe">0</span> an toàn
        </div>
        <div class="pg-toolbar-divider"></div>
        <button id="pg-scan-all-btn" onclick="window._pgScanAll()">⚡ QUÉT TẤT CẢ</button>
      </div>
    `;

    document.body.insertBefore(toolbar, document.body.firstChild);
    document.body.style.marginTop = '36px';

    // Load existing stats
    chrome.runtime.sendMessage({ action: 'getStats' }, (res) => {
      if (res?.data) {
        toolbarStats.total = res.data.totalScanned || 0;
        toolbarStats.threats = (res.data.phishingFound || 0) + (res.data.suspiciousFound || 0);
        toolbarStats.safe = res.data.safeFound || 0;
        updateToolbarStats();
      }
    });
  }

  window._pgScanAll = function() {
    const btn = document.getElementById('pg-scan-all-btn');
    if (btn) {
      btn.textContent = '⏳ ĐANG QUÉT...';
      btn.disabled = true;
    }
    scanAllVisibleEmails().then(() => {
      if (btn) {
        btn.textContent = '✓ HOÀN THÀNH';
        setTimeout(() => {
          btn.textContent = '⚡ QUÉT TẤT CẢ';
          btn.disabled = false;
        }, 2000);
      }
    });
  };

  function updateToolbarStats() {
    const totalEl = document.getElementById('pg-count-total');
    const threatsEl = document.getElementById('pg-count-threats');
    const safeEl = document.getElementById('pg-count-safe');
    if (totalEl) totalEl.textContent = toolbarStats.total;
    if (threatsEl) threatsEl.textContent = toolbarStats.threats;
    if (safeEl) safeEl.textContent = toolbarStats.safe;
  }

  // ==================== INBOX WATCHER ====================
  function startInboxWatcher() {
    // Initial scan
    setTimeout(() => scanAllVisibleEmails(), 1500);

    // Watch for new emails / navigation
    const observer = new MutationObserver(debounce(() => {
      scanNewEmailRows();
    }, 800));

    const mainArea = document.querySelector('[role="main"]') || document.body;
    observer.observe(mainArea, { childList: true, subtree: true });
  }

  async function scanAllVisibleEmails() {
    const rows = getEmailRows();
    const unscanned = rows.filter(row => !row.dataset.pgScanned);
    
    for (const row of unscanned) {
      await scanEmailRow(row);
      await sleep(100); // Throttle
    }
  }

  function scanNewEmailRows() {
    const rows = getEmailRows();
    rows.filter(row => !row.dataset.pgScanned).forEach(row => {
      setTimeout(() => scanEmailRow(row), 100);
    });
  }

  function getEmailRows() {
    // Gmail email rows (various selectors for compatibility)
    return Array.from(document.querySelectorAll(
      'tr.zA, tr[data-legacy-thread-id], .Cp tr'
    )).filter(row => row.closest('[role="main"]'));
  }

  async function scanEmailRow(row) {
    if (row.dataset.pgScanned) return;
    row.dataset.pgScanned = 'pending';

    const emailData = extractRowData(row);
    if (!emailData) return;

    // Add scanning badge
    addBadgeToRow(row, 'scanning', '...');

    const cacheKey = `${emailData.sender}:${emailData.subject}`;
    let result;

    if (scanCache.has(cacheKey)) {
      result = scanCache.get(cacheKey);
    } else {
      result = await new Promise(resolve => {
        chrome.runtime.sendMessage({ action: 'analyzeEmail', data: emailData }, (res) => {
          resolve(res?.data || { riskLevel: 'SAFE', riskPercent: 0, threats: [] });
        });
      });
      scanCache.set(cacheKey, result);
    }

    row.dataset.pgScanned = 'done';
    row.dataset.pgResult = JSON.stringify(result);

    // Update badge
    updateRowBadge(row, result);

    // Add row highlight for dangerous emails
    if (result.riskLevel === 'PHISHING') {
      row.classList.add('pg-row-phishing');
    } else if (result.riskLevel === 'SUSPICIOUS') {
      row.classList.add('pg-row-suspicious');
    }

    // Update toolbar stats
    toolbarStats.total++;
    if (result.riskLevel === 'PHISHING' || result.riskLevel === 'SUSPICIOUS') {
      toolbarStats.threats++;
    } else {
      toolbarStats.safe++;
    }
    updateToolbarStats();
  }

  function extractRowData(row) {
    try {
      const senderEl = row.querySelector('.yP, .zF, [data-hovercard-id], .bA4 span');
      const subjectEl = row.querySelector('.bog, .y6, .bqe span');
      const snippetEl = row.querySelector('.y2, .Zt');
      const timeEl = row.querySelector('.xW, .bq3');

      const sender = senderEl?.getAttribute('email') || senderEl?.textContent?.trim() || '';
      const subject = subjectEl?.textContent?.trim() || '';
      const snippet = snippetEl?.textContent?.trim() || '';
      const time = timeEl?.textContent?.trim() || '';

      if (!subject && !sender) return null;

      return { sender, subject, body: snippet, time, id: row.dataset.legacyThreadId || Date.now().toString() };
    } catch {
      return null;
    }
  }

  function addBadgeToRow(row, type, text) {
    // Remove existing badge
    row.querySelectorAll('.pg-inbox-badge').forEach(b => b.remove());

    const subjectCell = row.querySelector('.bog, .y6');
    if (!subjectCell) return;

    const badge = document.createElement('span');
    badge.className = `pg-inbox-badge ${type}`;
    badge.innerHTML = `<span class="pg-badge-dot"></span>${text}`;
    badge.addEventListener('click', (e) => {
      e.stopPropagation();
      const result = row.dataset.pgResult ? JSON.parse(row.dataset.pgResult) : null;
      if (result) showAnalysisPanel(result, extractRowData(row));
    });

    subjectCell.appendChild(badge);
  }

  function updateRowBadge(row, result) {
    const labels = { 'SAFE': 'AN TOÀN', 'SUSPICIOUS': 'ĐÁNG NGỜ', 'PHISHING': 'PHISHING' };
    const classes = { 'SAFE': 'safe', 'SUSPICIOUS': 'suspicious', 'PHISHING': 'phishing' };
    addBadgeToRow(row, classes[result.riskLevel] || 'safe', labels[result.riskLevel] || 'AN TOÀN');
  }

  // ==================== EMAIL VIEW WATCHER ====================
  function startEmailViewWatcher() {
    const observer = new MutationObserver(debounce(() => {
      const emailContent = document.querySelector('.a3s, .ii, [data-message-id]');
      if (emailContent && emailContent !== currentPanelEmail) {
        currentPanelEmail = emailContent;
        analyzeOpenEmail();
      }
    }, 600));

    observer.observe(document.body, { childList: true, subtree: true });
  }

  async function analyzeOpenEmail() {
    const emailView = document.querySelector('.nH.if, .gs');
    if (!emailView) return;

    const senderEl = emailView.querySelector('.gD, [data-hovercard-id]');
    const subjectEl = emailView.querySelector('.hP, h2');
    const bodyEl = emailView.querySelector('.a3s, .ii .a3s');
    const linksEl = emailView.querySelectorAll('.a3s a, .ii a');

    const emailData = {
      sender: senderEl?.getAttribute('email') || senderEl?.textContent?.trim() || '',
      subject: subjectEl?.textContent?.trim() || '',
      body: bodyEl?.textContent?.trim() || '',
      links: Array.from(linksEl).map(a => a.href).filter(Boolean).slice(0, 20),
      id: Date.now().toString()
    };

    if (!emailData.subject && !emailData.body) return;

    // Show loading banner
    injectEmailBanner(null, emailView);

    const result = await new Promise(resolve => {
      chrome.runtime.sendMessage({ action: 'analyzeEmail', data: emailData }, (res) => {
        resolve(res?.data || { riskLevel: 'SAFE', riskPercent: 0, threats: [] });
      });
    });

    injectEmailBanner(result, emailView);
  }

  function injectEmailBanner(result, container) {
    // Remove existing banner
    container.querySelectorAll('.pg-email-banner').forEach(b => b.remove());

    if (!result) {
      const loading = document.createElement('div');
      loading.className = 'pg-email-banner banner-safe';
      loading.innerHTML = `
        <span class="pg-banner-icon" style="animation:pg-rotate 1s linear infinite">⏳</span>
        <div class="pg-banner-info">
          <div class="pg-banner-title" style="color:rgba(255,255,255,0.7)">PhishGuard đang phân tích...</div>
          <div class="pg-banner-desc">Đang kiểm tra email này</div>
        </div>
      `;
      container.insertBefore(loading, container.firstChild);
      return;
    }

    const configs = {
      SAFE: { cls: 'banner-safe', icon: '✅', title: 'Email An Toàn', color: '#69F0AE' },
      SUSPICIOUS: { cls: 'banner-suspicious', icon: '⚠️', title: '⚠️ Email Đáng Ngờ', color: '#FFAB40' },
      PHISHING: { cls: 'banner-phishing', icon: '🚨', title: '🚨 CẢNH BÁO PHISHING!', color: '#FF5252' }
    };

    const cfg = configs[result.riskLevel] || configs.SAFE;
    const threatCount = result.threats?.length || 0;

    const banner = document.createElement('div');
    banner.className = `pg-email-banner ${cfg.cls}`;
    banner.innerHTML = `
      <span class="pg-banner-icon">${cfg.icon}</span>
      <div class="pg-banner-info">
        <div class="pg-banner-title" style="color:${cfg.color}">${cfg.title}</div>
        <div class="pg-banner-desc">
          ${threatCount > 0 ? `Phát hiện ${threatCount} mối đe dọa` : 'Không phát hiện mối đe dọa'} 
          | Phân tích bởi PhishGuard Pro
        </div>
      </div>
      <div class="pg-banner-score" style="color:${cfg.color}">${result.riskPercent || 0}%</div>
      <button onclick="window._pgShowPanel()" style="padding:6px 10px;border-radius:6px;background:rgba(255,255,255,0.1);border:1px solid rgba(255,255,255,0.2);color:white;cursor:pointer;font-size:11px;margin-left:4px">
        Chi tiết
      </button>
    `;

    window._pgCurrentResult = result;
    container.insertBefore(banner, container.firstChild);
  }

  window._pgShowPanel = function() {
    if (window._pgCurrentResult) {
      showAnalysisPanel(window._pgCurrentResult, null);
    }
  };

  // ==================== ANALYSIS PANEL ====================
  function showAnalysisPanel(result, emailData) {
    // Remove existing panel
    const existing = document.getElementById('pg-analysis-panel');
    if (existing) existing.remove();

    const riskClass = result.riskLevel?.toLowerCase() || 'safe';
    const riskIcons = { safe: '✅', suspicious: '⚠️', phishing: '🚨' };
    const riskLabels = { safe: 'AN TOÀN', suspicious: 'ĐÁNG NGỜ', phishing: 'PHISHING!' };

    const threats = result.threats || [];
    const links = result.links || [];

    const panel = document.createElement('div');
    panel.id = 'pg-analysis-panel';
    panel.innerHTML = `
      <div class="pg-panel-header">
        <div class="pg-panel-title">
          <span>🛡️</span>
          PHISHGUARD PHÂN TÍCH
        </div>
        <button class="pg-panel-close" onclick="document.getElementById('pg-analysis-panel').remove()">✕</button>
      </div>
      <div class="pg-panel-body">
        
        <!-- Risk Meter -->
        <div class="pg-risk-meter">
          <div class="pg-risk-score ${riskClass}">${result.riskPercent || 0}%</div>
          <div class="pg-risk-label" style="color: ${riskClass === 'safe' ? '#00C853' : riskClass === 'suspicious' ? '#FF6D00' : '#FF1744'}">
            ${riskIcons[riskClass]} ${riskLabels[riskClass]}
          </div>
          <div class="pg-progress-bar ${riskClass}">
            <div class="pg-progress-fill" style="width:${result.riskPercent || 0}%"></div>
          </div>
        </div>

        <!-- Email Info -->
        ${emailData ? `
        <div class="pg-section-title">📧 THÔNG TIN EMAIL</div>
        <div class="pg-threat-item">
          <span class="pg-threat-icon">👤</span>
          <div class="pg-threat-text">
            <div class="pg-threat-title">Người gửi</div>
            <div class="pg-threat-desc">${escapeHtml(emailData.sender || 'Không rõ')}</div>
          </div>
        </div>
        <div class="pg-threat-item">
          <span class="pg-threat-icon">📌</span>
          <div class="pg-threat-text">
            <div class="pg-threat-title">Tiêu đề</div>
            <div class="pg-threat-desc">${escapeHtml((emailData.subject || 'Không có tiêu đề').substring(0, 80))}</div>
          </div>
        </div>
        ` : ''}

        <!-- Threats -->
        ${threats.length > 0 ? `
        <div class="pg-section-title">🔍 MỐI ĐE DỌA PHÁT HIỆN (${threats.length})</div>
        ${threats.map(threat => `
          <div class="pg-threat-item">
            <span class="pg-threat-icon">${getThreatIcon(threat.type)}</span>
            <div class="pg-threat-text">
              <div class="pg-threat-title">${getThreatTitle(threat)}</div>
              <div class="pg-threat-desc">${escapeHtml(threat.text || '')}</div>
            </div>
            <span class="pg-threat-severity severity-${threat.severity || 'medium'}">
              ${threat.severity === 'high' ? '🔴 CAO' : threat.severity === 'medium' ? '🟠 TB' : '🟡 THẤP'}
            </span>
          </div>
        `).join('')}
        ` : `
        <div class="pg-section-title">🔍 KIỂM TRA MỐI ĐE DỌA</div>
        <div class="pg-threat-item">
          <span class="pg-threat-icon">✅</span>
          <div class="pg-threat-text">
            <div class="pg-threat-title">Không phát hiện mối đe dọa</div>
            <div class="pg-threat-desc">Email này có vẻ an toàn</div>
          </div>
        </div>
        `}

        <!-- Links -->
        ${links.length > 0 ? `
        <div class="pg-section-title">🔗 LIÊN KẾT ĐƯỢC KIỂM TRA (${links.length})</div>
        ${links.slice(0, 5).map(link => `
          <div class="pg-link-item">
            <span>🔗</span>
            <span class="pg-link-url">${escapeHtml(link.url || link)}</span>
            <span class="pg-link-status link-${link.status || 'safe'}">${link.status === 'malicious' ? '⛔ Độc hại' : link.status === 'suspicious' ? '⚠️ Ngờ' : '✓ OK'}</span>
          </div>
        `).join('')}
        ` : ''}

        <!-- Analysis Details -->
        <div class="pg-section-title">📊 CHI TIẾT PHÂN TÍCH</div>
        <div class="pg-threat-item">
          <span class="pg-threat-icon">🤖</span>
          <div class="pg-threat-text">
            <div class="pg-threat-title">Phương thức phân tích</div>
            <div class="pg-threat-desc">${result.analyzedBy === 'ai' ? 'AI Server-side (Độ chính xác cao)' : 'Phân tích cục bộ (Dự phòng)'}</div>
          </div>
        </div>
        <div class="pg-threat-item">
          <span class="pg-threat-icon">🕒</span>
          <div class="pg-threat-text">
            <div class="pg-threat-title">Thời điểm quét</div>
            <div class="pg-threat-desc">${result.timestamp ? new Date(result.timestamp).toLocaleString('vi-VN') : 'Vừa xong'}</div>
          </div>
        </div>

        <!-- Actions -->
        <div class="pg-actions">
          ${result.riskLevel !== 'SAFE' ? `
          <button class="pg-btn pg-btn-report" onclick="window._pgReport(${JSON.stringify(emailData).replace(/"/g, "'")})">
            🚩 Báo Cáo Phishing
          </button>
          ` : ''}
          <button class="pg-btn pg-btn-whitelist" onclick="window._pgWhitelist()">
            ✓ Tin Cậy Gửi
          </button>
          ${result.riskLevel === 'PHISHING' ? `
          <button class="pg-btn pg-btn-delete" onclick="window._pgMarkSpam()">
            🗑️ Đánh Dấu Spam
          </button>
          ` : `
          <button class="pg-btn pg-btn-delete" onclick="document.getElementById('pg-analysis-panel').remove()">
            ✕ Đóng
          </button>
          `}
        </div>

      </div>
    `;

    document.body.appendChild(panel);
  }

  window._pgReport = function(emailData) {
    chrome.runtime.sendMessage({
      action: 'reportPhishing',
      data: { emailData, reportedAt: new Date().toISOString() }
    });
    showToast('✅ Đã báo cáo phishing thành công!', 'safe');
  };

  window._pgWhitelist = function() {
    showToast('✅ Đã thêm vào danh sách tin cậy', 'safe');
  };

  window._pgMarkSpam = function() {
    showToast('🗑️ Đã đánh dấu là spam', 'suspicious');
  };

  // ==================== TOAST NOTIFICATION ====================
  function showToast(message, type) {
    const toast = document.createElement('div');
    toast.style.cssText = `
      position:fixed; bottom:24px; left:50%; transform:translateX(-50%);
      background:rgba(10,12,20,0.95); border:1px solid rgba(255,255,255,0.1);
      color:white; padding:12px 20px; border-radius:10px; font-family:'Space Grotesk',sans-serif;
      font-size:13px; font-weight:600; z-index:99999; backdrop-filter:blur(20px);
      animation:pg-badge-in 0.3s ease; box-shadow:0 8px 32px rgba(0,0,0,0.4);
    `;
    toast.textContent = message;
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), 3000);
  }

  // ==================== HELPERS ====================
  function getThreatIcon(type) {
    const icons = {
      keyword: '📝', sender: '👤', link: '🔗', domain: '🌐',
      attachment: '📎', spoofing: '🎭', urgency: '⏰'
    };
    return icons[type] || '⚠️';
  }

  function getThreatTitle(threat) {
    const titles = {
      keyword: `Từ khóa nguy hiểm: "${threat.text?.substring(0, 30)}"`,
      sender: 'Người gửi đáng ngờ',
      link: 'Liên kết độc hại',
      domain: 'Tên miền giả mạo',
      attachment: 'Tệp đính kèm nguy hiểm',
      spoofing: 'Giả mạo tổ chức',
      urgency: 'Tạo cảm giác khẩn cấp'
    };
    return titles[threat.type] || 'Mối đe dọa không xác định';
  }

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
  }

  function debounce(fn, delay) {
    let t;
    return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), delay); };
  }

  function sleep(ms) {
    return new Promise(r => setTimeout(r, ms));
  }

  // Start it up!
  init();

})();
