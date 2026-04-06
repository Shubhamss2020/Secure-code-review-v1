"""
HTML Reporter — generates a beautiful, interactive dark-themed security report.
"""

import html
import json
from datetime import datetime
from pathlib import Path
from typing import List

from core.models import Finding, Severity


class HTMLReporter:
    def __init__(self, findings: List[Finding], scan_path: Path):
        self.findings = findings
        self.scan_path = scan_path

    def generate(self, output_path: str) -> str:
        html_content = self._build_html()
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)
        return str(Path(output_path).resolve())

    # ── Stats Helpers ─────────────────────────────────────────────────────────

    def _count(self, sev: str) -> int:
        return sum(1 for f in self.findings if f.severity.value == sev)

    def _by_category(self) -> dict:
        cats: dict = {}
        for f in self.findings:
            cats[f.category] = cats.get(f.category, 0) + 1
        return dict(sorted(cats.items(), key=lambda x: -x[1]))

    def _by_file(self) -> dict:
        files: dict = {}
        for f in self.findings:
            short = str(Path(f.file_path).relative_to(self.scan_path) if self.scan_path.is_dir() else Path(f.file_path).name)
            files[short] = files.get(short, 0) + 1
        return dict(sorted(files.items(), key=lambda x: -x[1])[:15])

    # ── Finding Card ──────────────────────────────────────────────────────────

    def _finding_card(self, f: Finding, idx: int) -> str:
        sev_color = f.severity.color()
        sev_bg = f.severity.bg_color()
        escaped_code = html.escape(f.code_snippet or "")
        escaped_desc = html.escape(f.description)
        escaped_rem = html.escape(f.remediation)

        try:
            rel_path = str(Path(f.file_path).relative_to(self.scan_path))
        except (ValueError, TypeError):
            rel_path = f.file_path

        tags_html = ""
        if f.cwe_id:
            tags_html += f'<span class="tag tag-cwe">{html.escape(f.cwe_id)}</span>'
        if f.owasp_category:
            tags_html += f'<span class="tag tag-owasp">{html.escape(f.owasp_category)}</span>'
        conf_cls = {"HIGH": "tag-conf-high", "MEDIUM": "tag-conf-med", "LOW": "tag-conf-low"}.get(f.confidence, "tag-conf-med")
        tags_html += f'<span class="tag {conf_cls}">Confidence: {f.confidence}</span>'
        tags_html += f'<span class="tag tag-analyzer">Engine: {f.analyzer}</span>'

        return f"""
<div class="finding-card" data-severity="{f.severity.value}" data-category="{html.escape(f.category)}"
     style="border-left: 4px solid {sev_color}; background: {sev_bg}">
  <div class="finding-header" onclick="toggleCard(this)">
    <div class="finding-left">
      <span class="severity-badge" style="background:{sev_color}">{f.severity.value}</span>
      <span class="finding-title">{html.escape(f.title)}</span>
    </div>
    <div class="finding-meta">
      <span class="file-path" title="{html.escape(f.file_path)}">
        📄 {html.escape(rel_path)}:{f.line_number}
      </span>
      <span class="rule-id">{html.escape(f.rule_id)}</span>
      <span class="chevron">▼</span>
    </div>
  </div>
  <div class="finding-body" style="display:none">
    <div class="finding-tags">{tags_html}</div>
    <div class="finding-section">
      <h4>📋 Description</h4>
      <p>{escaped_desc}</p>
    </div>
    <div class="finding-section">
      <h4>💻 Vulnerable Code (Line {f.line_number})</h4>
      <div class="code-block">
        <div class="code-lineno">{f.line_number}</div>
        <pre><code>{escaped_code}</code></pre>
      </div>
    </div>
    <div class="finding-section remediation-section">
      <h4>🔧 Remediation</h4>
      <p>{escaped_rem}</p>
    </div>
    <div class="finding-section">
      <h4>📁 Full Path</h4>
      <code class="full-path">{html.escape(f.file_path)}</code>
    </div>
  </div>
</div>"""

    # ── Full HTML ─────────────────────────────────────────────────────────────

    def _build_html(self) -> str:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        total = len(self.findings)
        n_crit = self._count("CRITICAL")
        n_high = self._count("HIGH")
        n_med = self._count("MEDIUM")
        n_low = self._count("LOW")
        n_info = self._count("INFO")

        by_cat = self._by_category()
        by_file = self._by_file()

        cat_labels = json.dumps(list(by_cat.keys()))
        cat_data = json.dumps(list(by_cat.values()))
        file_labels = json.dumps(list(by_file.keys()))
        file_data = json.dumps(list(by_file.values()))

        # Build all finding cards
        cards_html = ""
        for idx, f in enumerate(self.findings):
            cards_html += self._finding_card(f, idx)

        if not cards_html:
            cards_html = """
            <div style="text-align:center; padding: 80px 40px; color: #6b7280;">
              <div style="font-size: 4rem; margin-bottom: 16px;">🎉</div>
              <h2 style="color: #10b981; font-size: 1.5rem;">No vulnerabilities found!</h2>
              <p>The scanned codebase passed all security checks.</p>
            </div>"""

        # Unique categories for filter buttons
        categories = sorted(set(f.category for f in self.findings))
        filter_btns = '<button class="filter-btn active" onclick="filterFindings(\'all\', this)">All</button>'
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = self._count(sev)
            if count:
                color = Severity[sev].color()
                filter_btns += f'<button class="filter-btn" onclick="filterSeverity(\'{sev}\', this)" style="--sev-color:{color}">{sev} <span class="filter-count">{count}</span></button>'

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Security Scan Report — {html.escape(str(self.scan_path.name))}</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
  <style>
    :root {{
      --bg: #0f1117;
      --surface: #1a1d27;
      --surface2: #232635;
      --border: #2d3148;
      --text: #e2e8f0;
      --text-muted: #8892a4;
      --accent: #6366f1;
      --accent-glow: rgba(99,102,241,0.3);
      --critical: #dc2626;
      --high: #f97316;
      --medium: #f59e0b;
      --low: #3b82f6;
      --info: #6b7280;
      --success: #10b981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      min-height: 100vh;
    }}
    /* ── Header ── */
    .header {{
      background: linear-gradient(135deg, #0f1117 0%, #1a1d27 50%, #1e1b4b 100%);
      border-bottom: 1px solid var(--border);
      padding: 32px 48px;
      position: sticky;
      top: 0;
      z-index: 100;
      backdrop-filter: blur(12px);
    }}
    .header-top {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 16px;
    }}
    .logo {{
      display: flex;
      align-items: center;
      gap: 12px;
    }}
    .logo-icon {{
      font-size: 2.5rem;
      filter: drop-shadow(0 0 12px rgba(99,102,241,0.6));
    }}
    .logo-text h1 {{
      font-size: 1.4rem;
      font-weight: 700;
      background: linear-gradient(135deg, #a5b4fc, #818cf8, #6366f1);
      -webkit-background-clip: text;
      -webkit-text-fill-color: transparent;
      background-clip: text;
    }}
    .logo-text p {{
      font-size: 0.8rem;
      color: var(--text-muted);
      margin-top: 2px;
    }}
    .header-meta {{
      text-align: right;
      font-size: 0.8rem;
      color: var(--text-muted);
    }}
    .header-meta strong {{ color: var(--text); }}
    /* ── Main Layout ── */
    .main {{ max-width: 1400px; margin: 0 auto; padding: 40px 48px; }}
    /* ── Summary Cards ── */
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 16px;
      margin-bottom: 40px;
    }}
    .stat-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px 20px;
      text-align: center;
      transition: transform 0.2s, box-shadow 0.2s;
      cursor: pointer;
      position: relative;
      overflow: hidden;
    }}
    .stat-card::before {{
      content: '';
      position: absolute;
      top: 0; left: 0; right: 0;
      height: 3px;
      background: var(--card-color, var(--accent));
    }}
    .stat-card:hover {{
      transform: translateY(-3px);
      box-shadow: 0 8px 30px rgba(0,0,0,0.4);
    }}
    .stat-number {{
      font-size: 2.4rem;
      font-weight: 800;
      color: var(--card-color, var(--text));
      line-height: 1;
      margin-bottom: 6px;
    }}
    .stat-label {{ font-size: 0.75rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.08em; }}
    /* ── Charts Section ── */
    .charts-grid {{
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 24px;
      margin-bottom: 40px;
    }}
    @media(max-width: 900px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
    .chart-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
    }}
    .chart-card h3 {{
      font-size: 0.9rem;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.08em;
      margin-bottom: 20px;
    }}
    canvas {{ max-height: 260px; }}
    /* ── Findings Section ── */
    .findings-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 20px;
      flex-wrap: wrap;
      gap: 12px;
    }}
    .findings-header h2 {{
      font-size: 1.2rem;
      font-weight: 600;
    }}
    .search-box {{
      display: flex;
      align-items: center;
      gap: 8px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 14px;
      min-width: 280px;
    }}
    .search-box input {{
      background: none;
      border: none;
      outline: none;
      color: var(--text);
      font-size: 0.9rem;
      width: 100%;
    }}
    .filter-bar {{
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
      margin-bottom: 20px;
    }}
    .filter-btn {{
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--text);
      padding: 6px 14px;
      border-radius: 999px;
      font-size: 0.82rem;
      cursor: pointer;
      transition: all 0.2s;
      display: flex;
      align-items: center;
      gap: 6px;
    }}
    .filter-btn:hover, .filter-btn.active {{
      background: var(--sev-color, var(--accent));
      border-color: var(--sev-color, var(--accent));
      color: #fff;
    }}
    .filter-count {{
      background: rgba(255,255,255,0.2);
      border-radius: 999px;
      padding: 1px 6px;
      font-size: 0.75rem;
    }}
    /* ── Finding Cards ── */
    .findings-list {{ display: flex; flex-direction: column; gap: 12px; }}
    .finding-card {{
      border-radius: 10px;
      overflow: hidden;
      transition: box-shadow 0.2s;
    }}
    .finding-card:hover {{ box-shadow: 0 4px 20px rgba(0,0,0,0.3); }}
    .finding-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 18px;
      cursor: pointer;
      user-select: none;
      gap: 12px;
    }}
    .finding-left {{
      display: flex;
      align-items: center;
      gap: 12px;
      min-width: 0;
    }}
    .severity-badge {{
      font-size: 0.65rem;
      font-weight: 700;
      padding: 3px 8px;
      border-radius: 4px;
      color: #fff;
      white-space: nowrap;
      letter-spacing: 0.05em;
    }}
    .finding-title {{
      font-weight: 600;
      font-size: 0.92rem;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }}
    .finding-meta {{
      display: flex;
      align-items: center;
      gap: 12px;
      flex-shrink: 0;
      font-size: 0.8rem;
      color: var(--text-muted);
    }}
    .file-path {{
      font-family: monospace;
      font-size: 0.78rem;
      background: rgba(255,255,255,0.06);
      padding: 2px 8px;
      border-radius: 4px;
      max-width: 300px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .rule-id {{
      font-size: 0.72rem;
      color: var(--text-muted);
      font-family: monospace;
    }}
    .chevron {{ transition: transform 0.2s; font-size: 0.7rem; }}
    .chevron.open {{ transform: rotate(180deg); }}
    .finding-body {{
      padding: 0 18px 18px;
      border-top: 1px solid rgba(255,255,255,0.06);
    }}
    .finding-tags {{
      display: flex;
      gap: 6px;
      flex-wrap: wrap;
      margin: 12px 0;
    }}
    .tag {{
      font-size: 0.72rem;
      padding: 2px 8px;
      border-radius: 4px;
      font-weight: 500;
    }}
    .tag-cwe {{ background: rgba(99,102,241,0.2); color: #a5b4fc; }}
    .tag-owasp {{ background: rgba(236,72,153,0.2); color: #f9a8d4; }}
    .tag-conf-high {{ background: rgba(16,185,129,0.2); color: #6ee7b7; }}
    .tag-conf-med {{ background: rgba(245,158,11,0.2); color: #fcd34d; }}
    .tag-conf-low {{ background: rgba(107,114,128,0.2); color: #9ca3af; }}
    .tag-analyzer {{ background: rgba(59,130,246,0.15); color: #93c5fd; }}
    .finding-section {{ margin-top: 14px; }}
    .finding-section h4 {{
      font-size: 0.8rem;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.06em;
      margin-bottom: 8px;
    }}
    .finding-section p {{ font-size: 0.88rem; color: var(--text); line-height: 1.7; }}
    .code-block {{
      display: flex;
      background: #0d1117;
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
      font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace;
      font-size: 0.83rem;
    }}
    .code-lineno {{
      background: rgba(255,255,255,0.04);
      color: var(--text-muted);
      padding: 12px 10px;
      min-width: 44px;
      text-align: right;
      border-right: 1px solid var(--border);
      user-select: none;
    }}
    .code-block pre {{
      padding: 12px 16px;
      overflow-x: auto;
      flex: 1;
      white-space: pre-wrap;
      word-break: break-all;
    }}
    .code-block code {{ color: #f8f8f2; }}
    .remediation-section {{ 
      background: rgba(16,185,129,0.08);
      border: 1px solid rgba(16,185,129,0.2);
      border-radius: 8px;
      padding: 14px;
    }}
    .remediation-section h4 {{ color: #6ee7b7; }}
    .remediation-section p {{ color: #a7f3d0; }}
    .full-path {{
      font-family: monospace;
      font-size: 0.78rem;
      color: var(--text-muted);
      word-break: break-all;
    }}
    /* ── Footer ── */
    .footer {{
      border-top: 1px solid var(--border);
      padding: 24px 48px;
      text-align: center;
      color: var(--text-muted);
      font-size: 0.8rem;
      margin-top: 40px;
    }}
    /* ── No results ── */
    .no-results {{
      text-align: center;
      padding: 60px 40px;
      color: var(--text-muted);
      display: none;
    }}
    /* ── Scrollbar ── */
    ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
    ::-webkit-scrollbar-track {{ background: var(--bg); }}
    ::-webkit-scrollbar-thumb {{ background: var(--border); border-radius: 3px; }}
  </style>
</head>
<body>

<header class="header">
  <div class="header-top">
    <div class="logo">
      <span class="logo-icon">🛡️</span>
      <div class="logo-text">
        <h1>Source Code Security Scanner</h1>
        <p>Automated Vulnerability Detection Report</p>
      </div>
    </div>
    <div class="header-meta">
      <div>📁 <strong>{html.escape(str(self.scan_path))}</strong></div>
      <div>🕐 Generated: <strong>{now}</strong></div>
      <div>🔍 Total Findings: <strong>{total}</strong></div>
    </div>
  </div>
</header>

<main class="main">
  <!-- Summary Cards -->
  <div class="summary-grid">
    <div class="stat-card" style="--card-color: #dc2626" onclick="filterSeverity('CRITICAL', null)">
      <div class="stat-number">{n_crit}</div>
      <div class="stat-label">🔴 Critical</div>
    </div>
    <div class="stat-card" style="--card-color: #f97316" onclick="filterSeverity('HIGH', null)">
      <div class="stat-number">{n_high}</div>
      <div class="stat-label">🟠 High</div>
    </div>
    <div class="stat-card" style="--card-color: #f59e0b" onclick="filterSeverity('MEDIUM', null)">
      <div class="stat-number">{n_med}</div>
      <div class="stat-label">🟡 Medium</div>
    </div>
    <div class="stat-card" style="--card-color: #3b82f6" onclick="filterSeverity('LOW', null)">
      <div class="stat-number">{n_low}</div>
      <div class="stat-label">🔵 Low</div>
    </div>
    <div class="stat-card" style="--card-color: #6b7280" onclick="filterSeverity('INFO', null)">
      <div class="stat-number">{n_info}</div>
      <div class="stat-label">⚪ Info</div>
    </div>
    <div class="stat-card" style="--card-color: #6366f1">
      <div class="stat-number">{total}</div>
      <div class="stat-label">Total Issues</div>
    </div>
  </div>

  <!-- Charts -->
  <div class="charts-grid">
    <div class="chart-card">
      <h3>Findings by Severity</h3>
      <canvas id="severityChart"></canvas>
    </div>
    <div class="chart-card">
      <h3>Top Vulnerability Categories</h3>
      <canvas id="categoryChart"></canvas>
    </div>
  </div>

  <!-- Findings -->
  <div class="findings-header">
    <h2>🔍 Findings ({total})</h2>
    <div class="search-box">
      <span>🔍</span>
      <input type="text" id="searchInput" placeholder="Search findings, files, rules..."
             oninput="searchFindings(this.value)" />
    </div>
  </div>

  <div class="filter-bar" id="filterBar">
    {filter_btns}
  </div>

  <div class="findings-list" id="findingsList">
    {cards_html}
  </div>
  <div class="no-results" id="noResults">
    <div style="font-size:3rem">🔍</div>
    <p>No findings match your filter.</p>
  </div>
</main>

<footer class="footer">
  Generated by <strong>Source Code Security Scanner</strong> &nbsp;|&nbsp;
  Scanned: <code>{html.escape(str(self.scan_path))}</code> &nbsp;|&nbsp;
  {now}
</footer>

<script>
  const findingsList = document.getElementById('findingsList');
  const noResults = document.getElementById('noResults');
  let currentSeverity = 'all';
  let currentSearch = '';

  // ── Charts ──────────────────────────────────────────────────────────────────
  const chartDefaults = {{
    plugins: {{
      legend: {{ labels: {{ color: '#e2e8f0', font: {{ size: 12 }} }} }},
    }},
    animation: {{ duration: 800, easing: 'easeInOutQuart' }},
  }};

  new Chart(document.getElementById('severityChart'), {{
    type: 'doughnut',
    data: {{
      labels: ['Critical', 'High', 'Medium', 'Low', 'Info'],
      datasets: [{{
        data: [{n_crit}, {n_high}, {n_med}, {n_low}, {n_info}],
        backgroundColor: ['#dc2626','#f97316','#f59e0b','#3b82f6','#6b7280'],
        borderWidth: 2,
        borderColor: '#1a1d27',
        hoverOffset: 8,
      }}]
    }},
    options: {{
      ...chartDefaults,
      cutout: '65%',
      plugins: {{
        ...chartDefaults.plugins,
        tooltip: {{ callbacks: {{ label: ctx => ` ${{ctx.label}}: ${{ctx.parsed}}` }} }}
      }}
    }}
  }});

  new Chart(document.getElementById('categoryChart'), {{
    type: 'bar',
    data: {{
      labels: {cat_labels},
      datasets: [{{
        label: 'Findings',
        data: {cat_data},
        backgroundColor: 'rgba(99,102,241,0.7)',
        borderColor: '#6366f1',
        borderWidth: 1,
        borderRadius: 4,
      }}]
    }},
    options: {{
      ...chartDefaults,
      indexAxis: 'y',
      plugins: {{ legend: {{ display: false }} }},
      scales: {{
        x: {{ grid: {{ color: 'rgba(255,255,255,0.05)' }}, ticks: {{ color: '#8892a4' }} }},
        y: {{ grid: {{ display: false }}, ticks: {{ color: '#e2e8f0', font: {{ size: 11 }} }} }},
      }}
    }}
  }});

  // ── Toggle Cards ────────────────────────────────────────────────────────────
  function toggleCard(header) {{
    const body = header.nextElementSibling;
    const chevron = header.querySelector('.chevron');
    if (body.style.display === 'none') {{
      body.style.display = 'block';
      chevron.classList.add('open');
    }} else {{
      body.style.display = 'none';
      chevron.classList.remove('open');
    }}
  }}

  // ── Filtering ────────────────────────────────────────────────────────────────
  function filterSeverity(sev, btn) {{
    currentSeverity = sev;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    applyFilters();
  }}

  function filterFindings(val, btn) {{
    currentSeverity = 'all';
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    if (btn) btn.classList.add('active');
    applyFilters();
  }}

  function searchFindings(val) {{
    currentSearch = val.toLowerCase();
    applyFilters();
  }}

  function applyFilters() {{
    const cards = findingsList.querySelectorAll('.finding-card');
    let visible = 0;
    cards.forEach(card => {{
      const sev = card.dataset.severity || '';
      const text = card.textContent.toLowerCase();
      const sevMatch = currentSeverity === 'all' || sev === currentSeverity;
      const searchMatch = !currentSearch || text.includes(currentSearch);
      if (sevMatch && searchMatch) {{
        card.style.display = '';
        visible++;
      }} else {{
        card.style.display = 'none';
      }}
    }});
    noResults.style.display = visible === 0 ? 'block' : 'none';
  }}

  // Auto-expand CRITICAL findings
  document.querySelectorAll('.finding-card[data-severity="CRITICAL"] .finding-header').forEach(h => {{
    const body = h.nextElementSibling;
    const chevron = h.querySelector('.chevron');
    body.style.display = 'block';
    chevron.classList.add('open');
  }});
</script>
</body>
</html>"""
