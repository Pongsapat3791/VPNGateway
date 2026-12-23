(() => {
  "use strict";

  const TOKEN = document.querySelector('meta[name="ctf-token"]')?.getAttribute("content") || "";

  const I18N = {
    th: {
      "nav.overview": "ภาพรวม",
      "nav.client": "เชื่อมต่อ .ovpn",
      "nav.server": "เซิร์ฟเวอร์ & ออก .ovpn",
      "nav.network": "Ping & เครือข่าย",
      "nav.doctor": "ตรวจระบบ (Doctor)",
      "nav.exit": "ปิดโปรแกรม",
      "common.refresh": "รีเฟรช",
      "common.copy": "คัดลอก",
      "common.clear": "ล้าง",
      "tab.overview.title": "ภาพรวมระบบ",
      "tab.overview.sub": "Split-Tunnel OpenVPN สำหรับ CTF Lab — ping เข้า Lab ได้และยังคุยกับวง LAN เดิมได้",
      "tab.client.title": "เชื่อมต่อ .ovpn (Split-Tunnel Client)",
      "tab.client.sub": "ตรวจไฟล์ ลบ redirect-gateway/script hook อัตโนมัติ และเช็ค ping หลังต่อติด",
      "tab.server.title": "เซิร์ฟเวอร์ OpenVPN & ออกไฟล์ .ovpn",
      "tab.server.sub": "สร้าง PKI (ECDSA/RSA), server.conf แบบไม่ทับ Gateway และจัดการเพิกถอนสิทธิ์ (CRL)",
      "tab.network.title": "Ping Matrix & เครือข่าย",
      "tab.network.sub": "ทดสอบการเข้าถึง LAN Gateway และเครื่องเป้าหมายใน CTF Lab พร้อมกัน",
      "tab.doctor.title": "ตรวจระบบ (Doctor)",
      "tab.doctor.sub": "วิเคราะห์ความพร้อมของ OpenVPN, TUN, Firewall, สิทธิ์ และปัญหา Subnet ชนวง LAN",
      "ov.eyebrow": "สถานะ SPLIT-TUNNEL GATEWAY",
      "ov.openClient": "นำเข้าไฟล์ .ovpn",
      "ov.openServer": "จัดการ Server / ออกไฟล์",
      "ov.pingLan": "ทดสอบ Ping LAN",
      "ov.recentLogs": "Activity Log ล่าสุด",
      "ov.viewAll": "ดูทั้งหมด →",
      "kpi.gateway": "LAN Gateway",
      "kpi.ovpn": "OpenVPN Engine",
      "kpi.tunnel": "Assigned VPN IP",
      "kpi.priv": "สิทธิ์การรัน",
      "cli.importTitle": "นำเข้าไฟล์ .ovpn",
      "cli.safeBadge": "ไม่แก้ไฟล์ต้นฉบับ",
      "cli.dropTitle": "ลากไฟล์ .ovpn มาวางที่นี่ หรือคลิกเพื่อเลือกไฟล์",
      "cli.dropSub": "รองรับทั้งไฟล์จาก Server ของคุณ, Hack The Box, TryHackMe และ OffSec",
      "cli.keepDns": "คงค่า DNS ของวง LAN เดิม",
      "cli.keepDnsSub": "บล็อก dhcp-option DNS เพื่อกันเน็ต/LAN ชื่อหาย",
      "cli.noPull": "ไม่รับ route จาก Server (route-nopull)",
      "cli.noPullSub": "ใช้เมื่ออยากกำหนด Lab CIDR เองทั้งหมด",
      "cli.allowScripts": "อนุญาต script/plugin ในไฟล์",
      "cli.allowScriptsSub": "ปิดไว้เพื่อความปลอดภัยเมื่อใช้ไฟล์จากภายนอก",
      "cli.labCidrs": "CTF Lab CIDRs เพิ่มเติม (คั่นด้วย ,)",
      "cli.keepLan": "วง LAN/VLAN เพิ่มเติมที่ต้องออก Gateway เดิม",
      "cli.pingTargets": "Ping IP เป้าหมายอัตโนมัติหลังต่อติด",
      "cli.connect": "เชื่อมต่อ Split-Tunnel",
      "cli.disconnect": "ตัดการเชื่อมต่อ",
      "cli.dryRun": "Dry-Run",
      "cli.saveSplit": "บันทึก *-split.ovpn",
      "cli.inspectTitle": "ผลการวิเคราะห์ Split-Tunnel",
      "cli.preview": "ดูโค้ดที่ปรับแล้ว",
      "cli.emptyInspect": "นำเข้าไฟล์ .ovpn ทางซ้ายเพื่อตรวจสอบ redirect-gateway, script hooks และการชนกับวง LAN",
      "cli.removed": "รายการที่ถูกตัดออกเพื่อความปลอดภัย",
      "cli.added": "Directive Split-Tunnel ที่เพิ่มให้",
      "cli.warnings": "คำเตือน",
      "cli.verify": "ผลการตรวจหลังเชื่อมต่อ",
      "cli.liveLog": "Live OpenVPN Console",
      "srv.setupTitle": "ตั้งค่า OpenVPN Server & PKI",
      "srv.openDir": "เปิดโฟลเดอร์",
      "srv.dir": "โฟลเดอร์ Server",
      "srv.load": "โหลดข้อมูล",
      "srv.host": "Host / IP สาธารณะหรือ LAN",
      "srv.port": "Port",
      "srv.proto": "Protocol",
      "srv.vpnSub": "VPN Tunnel Subnet",
      "srv.labCidrs": "CTF Lab CIDRs ที่จะ push ให้ Client (คั่นด้วย ,)",
      "srv.iface": "Interface (Linux, ไม่บังคับ)",
      "srv.keyType": "ชนิดกุญแจ PKI",
      "srv.nat": "เปิด NAT (MASQUERADE)",
      "srv.natSub": "ให้ Client ping เข้า Lab ได้ทันทีโดยไม่ต้องเพิ่ม route ที่เครื่อง Lab",
      "srv.c2c": "อนุญาต client-to-client",
      "srv.c2cSub": "ให้ผู้เล่นที่ต่อ VPN ping หากันเองได้",
      "srv.initBtn": "สร้าง Server & PKI",
      "srv.viewConf": "ดู server.conf",
      "srv.viewFw": "สคริปต์ Firewall",
      "srv.clientsTitle": "ออกไฟล์ .ovpn & จัดการสิทธิ์",
      "srv.issueBtn": "ออก .ovpn",
      "srv.colName": "ชื่อ",
      "srv.colStatus": "สถานะ",
      "srv.colExpires": "หมดอายุ",
      "srv.colActions": "จัดการ",
      "net.pingTitle": "ทดสอบ Ping Matrix",
      "net.autoLan": "รวม LAN Gateway อัตโนมัติ",
      "net.runPing": "เริ่ม Ping",
      "net.ifacesTitle": "Network Interfaces ที่ตรวจพบ",
      "doc.title": "ตรวจสอบความพร้อมระบบ (Doctor)",
      "doc.sub": "เช็ค OpenVPN, /dev/net/tun, สิทธิ์ Admin/root, Firewall, PKI และปัญหา IP ชนวง LAN",
      "doc.runBtn": "รันตรวจสอบ",
    },
    en: {
      "nav.overview": "Overview",
      "nav.client": "Client (.ovpn)",
      "nav.server": "Server & Profiles",
      "nav.network": "Ping & Network",
      "nav.doctor": "Doctor",
      "nav.exit": "Exit App",
      "common.refresh": "Refresh",
      "common.copy": "Copy",
      "common.clear": "Clear",
      "tab.overview.title": "System Overview",
      "tab.overview.sub": "Split-tunnel OpenVPN for CTF labs — ping lab targets while keeping LAN reachable",
      "tab.client.title": "Client (.ovpn Split-Tunnel)",
      "tab.client.sub": "Inspect profiles, strip redirect-gateway/hooks, and verify LAN + CTF pings",
      "tab.server.title": "OpenVPN Server & .ovpn Issuer",
      "tab.server.sub": "Generate PKI (ECDSA/RSA), split-tunnel server.conf, and manage CRL revocations",
      "tab.network.title": "Ping Matrix & Network",
      "tab.network.sub": "Check reachability across your LAN gateway and CTF targets in parallel",
      "tab.doctor.title": "System Doctor",
      "tab.doctor.sub": "Diagnose OpenVPN, TUN, permissions, firewall, PKI, and LAN subnet overlaps",
      "ov.eyebrow": "SPLIT-TUNNEL GATEWAY STATUS",
      "ov.openClient": "Import .ovpn",
      "ov.openServer": "Manage Server",
      "ov.pingLan": "Ping LAN Gateway",
      "ov.recentLogs": "Recent Activity Log",
      "ov.viewAll": "View all →",
      "kpi.gateway": "LAN Gateway",
      "kpi.ovpn": "OpenVPN Engine",
      "kpi.tunnel": "Assigned VPN IP",
      "kpi.priv": "Privileges",
      "cli.importTitle": "Import .ovpn Profile",
      "cli.safeBadge": "Original file untouched",
      "cli.dropTitle": "Drop an .ovpn file here or click to browse",
      "cli.dropSub": "Works with your own server, Hack The Box, TryHackMe, and OffSec profiles",
      "cli.keepDns": "Keep local LAN DNS",
      "cli.keepDnsSub": "Ignore dhcp-option DNS to preserve local/internet resolution",
      "cli.noPull": "Ignore server-pushed routes",
      "cli.noPullSub": "Use with explicit Lab CIDRs only (route-nopull)",
      "cli.allowScripts": "Allow script/plugin hooks",
      "cli.allowScriptsSub": "Keep off for safety when importing untrusted profiles",
      "cli.labCidrs": "Extra CTF Lab CIDRs (comma-separated)",
      "cli.keepLan": "Extra LAN/VLAN CIDRs via net_gateway",
      "cli.pingTargets": "Auto-ping targets after connect",
      "cli.connect": "Connect Split-Tunnel",
      "cli.disconnect": "Disconnect",
      "cli.dryRun": "Dry-Run",
      "cli.saveSplit": "Save *-split.ovpn",
      "cli.inspectTitle": "Split-Tunnel Inspection",
      "cli.preview": "Preview Output",
      "cli.emptyInspect": "Import an .ovpn file on the left to inspect redirect-gateway, script hooks, and LAN overlaps",
      "cli.removed": "Removed for Safety / Split-Tunnel",
      "cli.added": "Injected Split-Tunnel Directives",
      "cli.warnings": "Warnings",
      "cli.verify": "Post-Connect Verification",
      "cli.liveLog": "Live OpenVPN Console",
      "srv.setupTitle": "OpenVPN Server & PKI Setup",
      "srv.openDir": "Open Folder",
      "srv.dir": "Server Directory",
      "srv.load": "Load",
      "srv.host": "Public / LAN Host or IP",
      "srv.port": "Port",
      "srv.proto": "Protocol",
      "srv.vpnSub": "VPN Tunnel Subnet",
      "srv.labCidrs": "CTF Lab CIDRs to push (comma-separated)",
      "srv.iface": "Interface (Linux, optional)",
      "srv.keyType": "PKI Key Type",
      "srv.nat": "Enable NAT (MASQUERADE)",
      "srv.natSub": "Reach lab hosts without adding static return routes on every target",
      "srv.c2c": "Enable client-to-client",
      "srv.c2cSub": "Allow VPN clients to ping each other",
      "srv.initBtn": "Init Server & PKI",
      "srv.viewConf": "View server.conf",
      "srv.viewFw": "Firewall Script",
      "srv.clientsTitle": "Client Profiles & Revocation",
      "srv.issueBtn": "Issue .ovpn",
      "srv.colName": "Name",
      "srv.colStatus": "Status",
      "srv.colExpires": "Expires",
      "srv.colActions": "Actions",
      "net.pingTitle": "Ping Matrix",
      "net.autoLan": "Includes LAN Gateway",
      "net.runPing": "Run Ping",
      "net.ifacesTitle": "Detected Network Interfaces",
      "doc.title": "System Doctor",
      "doc.sub": "Check OpenVPN, /dev/net/tun, privileges, firewall, PKI, and subnet overlaps",
      "doc.runBtn": "Run Diagnostics",
    },
  };

  const state = {
    lang: "th",
    tab: "overview",
    bootstrap: null,
    ovpnName: "",
    ovpnRaw: "",
    sanitized: null,
    serverData: null,
    logs: [],
    pendingRevoke: null,
    pendingReinit: false,
    modalText: "",
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function t(key) {
    return I18N[state.lang]?.[key] || I18N.en[key] || key;
  }

  function toast(msg, kind = "ok") {
    const stack = $("#toast-stack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3600);
  }

  function splitCsv(val) {
    return String(val || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function api(path, opts = {}) {
    const headers = { "X-CTF-Token": TOKEN, ...(opts.headers || {}) };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    const resp = await fetch(path, {
      method: opts.method || "GET",
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    const data = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function applyI18n() {
    document.documentElement.lang = state.lang;
    $$("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    $("#page-title").textContent = t(`tab.${state.tab}.title`);
    $("#page-sub").textContent = t(`tab.${state.tab}.sub`);
  }

  function switchTab(tab) {
    state.tab = tab;
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    $("#page-title").textContent = t(`tab.${tab}.title`);
    $("#page-sub").textContent = t(`tab.${tab}.sub`);
  }

  function renderModal(title, content) {
    state.modalText = content || "";
    $("#modal-title").textContent = title;
    $("#modal-body").textContent = content || "";
    $("#modal").hidden = false;
  }

  function closeModal() {
    $("#modal").hidden = true;
  }

  function renderLogs() {
    const makeHtml = (items) => {
      if (!items.length) {
        return `<div class="log-line"><span class="log-ts">--:--:--</span><span class="log-lvl log-lvl-INFO">INFO</span><span>${esc(
          state.lang === "th" ? "พร้อมใช้งาน — ยังไม่มีเหตุการณ์" : "Ready — no events yet"
        )}</span></div>`;
      }
      return items
        .map(
          (l) =>
            `<div class="log-line"><span class="log-ts">${esc(l.ts)}</span><span class="log-lvl log-lvl-${esc(
              l.level
            )}">${esc(l.level)}</span><span>${esc(l.text)}</span></div>`
        )
        .join("");
    };
    const cliBox = $("#client-log");
    cliBox.innerHTML = makeHtml(state.logs);
    cliBox.scrollTop = cliBox.scrollHeight;
    const ovBox = $("#overview-log");
    ovBox.innerHTML = makeHtml(state.logs.slice(-8));
    ovBox.scrollTop = ovBox.scrollHeight;
  }

  function renderClientState(cs) {
    const st = cs.status || "disconnected";
    const statusMap = {
      connected: { dot: "dot-ok", th: "เชื่อมต่อแล้ว", en: "Connected" },
      connecting: { dot: "dot-warn", th: "กำลังเชื่อมต่อ...", en: "Connecting..." },
      "dry-run": { dot: "dot-ok", th: "ผ่าน Dry-Run", en: "Dry-Run Ready" },
      error: { dot: "dot-err", th: "เชื่อมต่อล้มเหลว", en: "Error" },
      disconnected: { dot: "dot-idle", th: "พร้อมเชื่อมต่อ", en: "Ready" },
    };
    const info = statusMap[st] || statusMap.disconnected;

    $("#sidebar-dot").className = `dot ${info.dot}`;
    $("#hero-dot").className = `dot dot-lg ${info.dot}`;
    const label = info[state.lang];
    $("#sidebar-status-text").textContent = cs.vpn_ip ? `${label} (${cs.vpn_ip})` : label;
    $("#hero-status-title").textContent = label;
    $("#kpi-tunnel-ip").textContent = cs.vpn_ip || "—";
    $("#kpi-tunnel-hint").textContent =
      cs.pushed_routes && cs.pushed_routes.length
        ? `Routes: ${cs.pushed_routes.join(", ")}`
        : cs.profile_name || "Split-Tunnel Standby";

    const running = st === "connected" || st === "connecting";
    $("#btn-disconnect").hidden = !running;
    $("#btn-connect").disabled = running;

    const vpnLine = $("#topo-vpn-line");
    const vpnBox = $("#topo-vpn-box");
    const hasOverlap = state.sanitized?.overlaps?.length > 0;
    vpnLine.classList.toggle("active", st === "connected");
    vpnLine.classList.toggle("warn", hasOverlap);
    vpnBox.classList.toggle("active", st === "connected");
    vpnBox.classList.toggle("warn", hasOverlap);

    const routes = cs.pushed_routes?.length ? cs.pushed_routes : state.sanitized?.static_routes || [];
    $("#topo-lab-info").textContent = routes.length ? routes[0] : state.lang === "th" ? "รอเชื่อมต่อ .ovpn" : "Standby";

    if (cs.verification && cs.verification.length) {
      $("#verify-wrap").hidden = false;
      $("#verify-grid").innerHTML = cs.verification
        .map(
          (v) =>
            `<div class="verify-item ${v.ok ? "ok" : "fail"}"><div class="chip ${
              v.ok ? "chip-emerald" : "chip-rose"
            }">${v.ok ? "OK" : "FAIL"}</div><div style="font-weight:600;margin-top:6px">${esc(
              v.label
            )}</div><div class="mono" style="color:var(--text-muted)">${esc(v.target)}</div><div style="font-size:11.5px;color:var(--text-dim)">${esc(
              v.detail
            )}</div></div>`
        )
        .join("");
    }
  }

  function renderNetwork(net) {
    const gw = net?.default_gateway || "—";
    const iface = net?.default_interface || "—";
    const firstLan = net?.interfaces?.find((i) => !i.is_virtual);
    $("#top-lan-chip").textContent = `LAN: ${firstLan ? `${firstLan.network}` : "—"}`;
    $("#kpi-gw").textContent = gw;
    $("#kpi-gw-iface").textContent = iface;
    $("#topo-gw-ip").textContent = gw;
    $("#topo-local-ip").textContent = firstLan ? `${firstLan.ip}/${firstLan.prefix_len}` : "—";

    const tbody = $("#ifaces-tbody");
    const list = net?.interfaces || [];
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">No active IPv4 interfaces</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map(
        (i) =>
          `<tr><td class="mono">${esc(i.name)}</td><td class="mono">${esc(i.ip)}/${esc(
            i.prefix_len
          )}</td><td class="mono">${esc(i.network)}</td><td class="mono">${esc(
            i.gateway || "—"
          )}</td><td><span class="chip ${i.is_virtual ? "chip-muted" : "chip-emerald"}">${
            i.is_virtual ? "Virtual" : "Physical LAN"
          }</span></td></tr>`
      )
      .join("");
  }

  function renderBootstrap(data) {
    state.bootstrap = data;
    $("#app-version").textContent = `v${data.version}`;
    if (!$("#srv-dir").value) $("#srv-dir").value = data.default_server_dir || "vpn-server";

    const badges = [];
    badges.push(`<span class="chip chip-muted">${esc(data.os)}${data.is_wsl ? " (WSL2)" : ""}</span>`);
    badges.push(
      `<span class="chip ${data.is_admin ? "chip-emerald" : "chip-amber"}">${
        data.is_admin ? "Admin / Root" : "Standard User"
      }</span>`
    );
    $("#env-badges").innerHTML = badges.join("");

    $("#kpi-ovpn").textContent = data.openvpn_bin ? "Ready" : "Not Found";
    $("#kpi-ovpn").className = `kpi-value ${data.openvpn_bin ? "text-emerald" : "text-amber"}`;
    $("#kpi-ovpn-hint").textContent =
      data.openvpn_version ||
      (data.windows_guis?.length
        ? "GUI ready (export *-split.ovpn)"
        : "Export *-split.ovpn or install");

    $("#kpi-priv").textContent = data.is_admin ? "Elevated" : "Standard";
    $("#kpi-priv").className = `kpi-value ${data.is_admin ? "text-emerald" : "text-amber"}`;
    $("#kpi-priv-hint").textContent = data.is_admin
      ? "Can connect VPN directly"
      : "Needed for direct tun connect";

    renderNetwork(data.network);
    renderPrereqBanner(data);
    if (data.client) {
      state.logs = data.client.logs || [];
      renderLogs();
      renderClientState(data.client);
    }
  }

  function renderPrereqBanner(data) {
    const banner = $("#prereq-banner");
    const missingOvpn = !data.openvpn_bin;
    const missingAdmin = !data.is_admin;
    if (!missingOvpn && !missingAdmin) {
      banner.hidden = true;
      return;
    }
    banner.hidden = false;
    const isWin = String(data.os || "").toLowerCase().includes("windows");
    const msgs = [];
    if (missingOvpn) {
      msgs.push(
        state.lang === "th"
          ? "ยังไม่พบ OpenVPN (openvpn.exe) — ต้องติดตั้ง OpenVPN Community Edition เพื่อสร้างอุโมงค์ VPN (หรือกดบันทึก *-split.ovpn ไปใช้กับ OpenVPN GUI/Connect)"
          : "OpenVPN (openvpn.exe) not found — install OpenVPN Community Edition to connect directly (or export *-split.ovpn for OpenVPN GUI/Connect)"
      );
    }
    if (missingAdmin) {
      msgs.push(
        state.lang === "th"
          ? (isWin ? "กำลังรันแบบ Standard User — ต้องเปิดแบบ Administrator เพื่อสร้างอุโมงค์ VPN" : "ต้องรันด้วย sudo เพื่อสร้างอุโมงค์ VPN")
          : (isWin ? "Running as Standard User — Administrator is required to create a VPN tunnel" : "Run with sudo to create a VPN tunnel")
      );
    }
    $("#prereq-title").textContent =
      missingOvpn && missingAdmin
        ? (state.lang === "th" ? "ขั้นตอนก่อนใช้งาน: ติดตั้ง OpenVPN และเปิดแบบ Administrator" : "Setup required: Install OpenVPN & run as Administrator")
        : missingOvpn
        ? (state.lang === "th" ? "ขั้นตอนก่อนใช้งาน: ยังไม่พบ OpenVPN ในเครื่อง" : "Setup required: OpenVPN not installed")
        : (state.lang === "th" ? "ขั้นตอนก่อนใช้งาน: ต้องเปิดโปรแกรมแบบ Administrator" : "Setup required: Administrator privileges needed");
    $("#prereq-desc").textContent = msgs.join(" • ");
    $("#btn-install-ovpn").hidden = !(missingOvpn && isWin);
    $("#btn-relaunch-admin").hidden = !(missingAdmin && isWin);
  }

  async function refreshBootstrap() {
    try {
      const data = await api("/api/bootstrap");
      renderBootstrap(data);
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function currentClientPayload() {
    return {
      content: state.ovpnRaw,
      profile_name: state.ovpnName || "profile.ovpn",
      keep_local_dns: $("#opt-keep-dns").checked,
      no_pull_routes: $("#opt-no-pull").checked,
      allow_scripts: $("#opt-allow-scripts").checked,
      lab_cidrs: splitCsv($("#opt-lab-cidrs").value),
      keep_lan_cidrs: splitCsv($("#opt-keep-lan").value),
      ping_targets: splitCsv($("#opt-ping-targets").value),
      ping_lan: true,
      auth_username: $("#opt-auth-user").value,
      auth_password: $("#opt-auth-pass").value,
    };
  }

  async function inspectCurrentOvpn() {
    if (!state.ovpnRaw) return;
    try {
      const res = await api("/api/client/inspect", {
        method: "POST",
        body: currentClientPayload(),
      });
      state.sanitized = res;
      $("#inspect-empty").hidden = true;
      $("#inspect-results").hidden = false;
      $("#btn-preview-ovpn").disabled = false;

      const meta = [
        `<span class="chip chip-cyan">Remote: ${esc(res.remote_endpoints.join(", ") || "none")}</span>`,
        `<span class="chip chip-muted">Proto: ${esc(res.proto)}</span>`,
      ];
      if (res.static_routes.length) {
        meta.push(`<span class="chip chip-emerald">Routes: ${esc(res.static_routes.join(", "))}</span>`);
      }
      if (res.inline_auth_user_pass) {
        meta.push(`<span class="chip chip-emerald">auth-user-pass (inline)</span>`);
        $("#auth-creds-wrap").hidden = true;
      } else if (res.needs_auth_user_pass) {
        meta.push(`<span class="chip chip-amber">auth-user-pass (credentials needed)</span>`);
        $("#auth-creds-wrap").hidden = false;
      } else {
        $("#auth-creds-wrap").hidden = true;
      }
      $("#inspect-meta").innerHTML = meta.join("");

      const ovBox = $("#inspect-overlap-alert");
      if (res.overlaps.length) {
        ovBox.hidden = false;
        ovBox.textContent = res.overlaps
          .map(
            (o) =>
              `Subnet Overlap (${o.kind}): VPN ${o.vpn_cidr} ↔ LAN ${o.lan_cidr} (${o.interface})`
          )
          .join(" | ");
      } else {
        ovBox.hidden = true;
      }

      $("#inspect-removed").innerHTML = res.removed.length
        ? res.removed.map((x) => `<span class="chip chip-rose mono">− ${esc(x)}</span>`).join("")
        : `<span class="chip chip-emerald">${state.lang === "th" ? "ไม่พบ directive อันตราย" : "None found"}</span>`;

      $("#inspect-added").innerHTML = res.added.length
        ? res.added.map((x) => `<span class="chip chip-emerald mono">+ ${esc(x)}</span>`).join("")
        : `<span class="chip chip-muted">${state.lang === "th" ? "โปรไฟล์มี split-tunnel อยู่แล้ว" : "Already protected"}</span>`;

      if (res.warnings.length) {
        $("#inspect-warn-wrap").hidden = false;
        $("#inspect-warnings").innerHTML = res.warnings.map((w) => `<li>${esc(w)}</li>`).join("");
      } else {
        $("#inspect-warn-wrap").hidden = true;
      }

      renderNetwork(res.network);
      renderClientState(state.bootstrap?.client || { status: "disconnected" });
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function loadOvpnFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      state.ovpnName = file.name;
      state.ovpnRaw = String(reader.result || "");
      $("#drop-filename").textContent = `✓ ${file.name} (${Math.round(file.size / 1024)} KB)`;
      inspectCurrentOvpn();
      toast(`Loaded ${file.name}`, "ok");
    };
    reader.readAsText(file);
  }

  function downloadText(filename, text) {
    const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 500);
  }

  async function loadServer() {
    const sdir = $("#srv-dir").value.trim();
    if (!sdir) return;
    try {
      const data = await api("/api/server/load", { method: "POST", body: { dir: sdir } });
      state.serverData = data;
      const chip = $("#srv-health-chip");
      const tbody = $("#srv-clients-tbody");
      const stats = $("#srv-stats-bar");
      if (!data.exists) {
        chip.className = "chip chip-muted";
        chip.textContent = state.lang === "th" ? "ยังไม่ได้สร้าง" : "Not initialized";
        stats.hidden = true;
        $("#btn-srv-conf").disabled = true;
        $("#btn-srv-fw").disabled = true;
        tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">${esc(
          state.lang === "th" ? "ยังไม่มี Server ในโฟลเดอร์นี้" : "No server initialized in this folder"
        )}</td></tr>`;
        return;
      }

      const cfg = data.config;
      $("#srv-host").value = cfg.public_host;
      $("#srv-port").value = cfg.port;
      $("#srv-proto").value = cfg.proto;
      $("#srv-vpn-sub").value = cfg.vpn_subnet;
      $("#srv-lab-cidrs").value = (cfg.lab_cidrs || []).join(", ");
      $("#srv-iface").value = cfg.interface || "";
      $("#srv-keytype").value = cfg.key_type || "ec";
      $("#srv-nat").checked = !!cfg.nat;
      $("#srv-c2c").checked = !!cfg.client_to_client;

      chip.className = data.overlaps?.length ? "chip chip-amber" : "chip chip-emerald";
      chip.textContent = data.overlaps?.length ? "Subnet Overlap" : "Healthy";
      $("#btn-srv-conf").disabled = false;
      $("#btn-srv-fw").disabled = false;

      stats.hidden = false;
      stats.innerHTML = [
        `<span class="chip chip-cyan">GW: ${esc(data.gateway_ip)}</span>`,
        `<span class="chip chip-emerald">CA: ${esc(data.ca_days_left)}d</span>`,
        `<span class="chip chip-emerald">Server: ${esc(data.server_days_left)}d</span>`,
        `<span class="chip ${data.crl_exists ? "chip-emerald" : "chip-rose"}">CRL: ${
          data.crl_exists ? "OK" : "Missing"
        }</span>`,
      ].join("");

      const clients = data.clients || [];
      if (!clients.length) {
        tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">${esc(
          state.lang === "th" ? "ยังไม่มี Client — กรอกชื่อแล้วกดออก .ovpn" : "No clients yet"
        )}</td></tr>`;
        return;
      }

      tbody.innerHTML = clients
        .map((c) => {
          const isValid = c.status === "valid";
          const revBtn =
            state.pendingRevoke === c.name
              ? `<button class="btn btn-danger btn-sm" data-confirm-revoke="${esc(c.name)}">Confirm</button>`
              : `<button class="btn-ghost btn-sm danger-text" data-revoke="${esc(c.name)}">Revoke</button>`;
          const dlBtn = c.has_ovpn
            ? `<button class="btn btn-secondary btn-sm" data-download-client="${esc(c.name)}">.ovpn</button>`
            : "";
          return `<tr>
            <td class="mono">${esc(c.name)}</td>
            <td><span class="chip ${isValid ? "chip-emerald" : "chip-rose"}">${esc(c.status)}</span></td>
            <td class="mono">${esc(c.expires_at.slice(0, 10))}</td>
            <td class="text-right"><div class="btn-row-tight" style="justify-content:flex-end">${
              isValid ? `${dlBtn}${revBtn}` : "—"
            }</div></td>
          </tr>`;
        })
        .join("");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runPing(targets) {
    try {
      const box = $("#ping-results");
      box.innerHTML = `<div class="empty-state">Pinging...</div>`;
      const data = await api("/api/ping", {
        method: "POST",
        body: { targets, include_lan: true, count: 2 },
      });
      renderNetwork(data.network);
      box.innerHTML = data.results
        .map((r) => {
          const pct = r.ok ? Math.min(100, Math.max(8, ((r.avg_ms || 1) / 100) * 100)) : 100;
          return `<div class="ping-card ${r.ok ? "ok" : "fail"}">
            <div class="ping-head">
              <strong class="mono">${esc(r.host)}</strong>
              <span class="chip ${r.ok ? "chip-emerald" : "chip-rose"}">${r.ok ? "OK" : "FAIL"}</span>
            </div>
            <div style="font-size:12px;color:var(--text-muted)">
              ${r.is_lan_gw ? "LAN Gateway • " : ""}${esc(r.received)}/${esc(r.sent)} recv • loss ${esc(
            r.loss_pct
          )}% • avg ${r.avg_ms !== null ? `${esc(r.avg_ms)} ms` : "timeout"}
            </div>
            <div class="ping-bar-bg"><div class="ping-bar-fill ${r.ok ? "" : "fail"}" style="width:${pct}%"></div></div>
          </div>`;
        })
        .join("");
      const okCnt = data.results.filter((r) => r.ok).length;
      toast(`Ping done: ${okCnt}/${data.results.length} reachable`, okCnt === data.results.length ? "ok" : "warn");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runDoctor() {
    try {
      const body = {};
      if (state.serverData?.exists) body.server_dir = state.serverData.dir;
      const data = await api("/api/doctor", { method: "POST", body });
      $("#doctor-summary").hidden = false;
      $("#doctor-summary").innerHTML = [
        `<span class="chip ${data.failures ? "chip-rose" : "chip-emerald"}">Failures: ${esc(data.failures)}</span>`,
        `<span class="chip ${data.warnings ? "chip-amber" : "chip-muted"}">Warnings: ${esc(data.warnings)}</span>`,
        `<span class="chip chip-cyan">Checks: ${esc(data.checks.length)}</span>`,
      ].join("");
      $("#doctor-list").innerHTML = data.checks
        .map((c) => {
          const cls =
            c.level === "OK"
              ? "chip-emerald"
              : c.level === "WARN"
              ? "chip-amber"
              : c.level === "FAIL"
              ? "chip-rose"
              : "chip-cyan";
          const hint = c.hint
            ? `<div class="doc-hint"><span>${esc(c.hint)}</span><button class="btn-ghost btn-sm" data-copy-text="${esc(
                c.hint
              )}">Copy</button></div>`
            : "";
          return `<div class="doc-item">
            <span class="chip ${cls}" style="min-width:58px;justify-content:center">${esc(c.level)}</span>
            <div class="doc-msg"><div>${esc(c.message)}</div>${hint}</div>
          </div>`;
        })
        .join("");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  function startEventStream() {
    const es = new EventSource(`/api/events?token=${encodeURIComponent(TOKEN)}`);
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "log") {
          state.logs.push(msg.data);
          if (state.logs.length > 300) state.logs.shift();
          renderLogs();
        } else if (msg.type === "state") {
          if (state.bootstrap) state.bootstrap.client = msg.data;
          if (Array.isArray(msg.data.logs)) {
            state.logs = msg.data.logs;
            renderLogs();
          }
          renderClientState(msg.data);
        }
      } catch (_) {}
    };
  }

  function bindEvents() {
    $$(".nav-item").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
    $$("[data-goto]").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.goto)));

    $("#btn-lang").addEventListener("click", () => {
      state.lang = state.lang === "th" ? "en" : "th";
      applyI18n();
      if (state.bootstrap) renderPrereqBanner(state.bootstrap);
      renderClientState(state.bootstrap?.client || { status: "disconnected" });
      renderLogs();
    });

    $("#btn-refresh").addEventListener("click", refreshBootstrap);
    $("#btn-prereq-recheck").addEventListener("click", async () => {
      await refreshBootstrap();
      toast(
        state.bootstrap?.openvpn_bin
          ? `Found OpenVPN: ${state.bootstrap.openvpn_bin}`
          : "Still cannot find openvpn.exe",
        state.bootstrap?.openvpn_bin ? "ok" : "warn"
      );
    });
    $("#btn-install-ovpn").addEventListener("click", async () => {
      try {
        const res = await api("/api/system/install-openvpn", { method: "POST" });
        toast(res.message || "Opened installer", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("#btn-relaunch-admin").addEventListener("click", async () => {
      try {
        await api("/api/system/relaunch-admin", { method: "POST" });
        window.close();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-shutdown").addEventListener("click", async () => {
      try {
        await api("/api/shutdown", { method: "POST" });
      } catch (_) {}
      window.close();
    });

    $("#btn-quick-ping").addEventListener("click", () => {
      switchTab("network");
      runPing(splitCsv($("#ping-targets-input").value));
    });

    // Dropzone
    const dz = $("#ovpn-dropzone");
    const fi = $("#ovpn-file-input");
    dz.addEventListener("click", () => fi.click());
    dz.addEventListener("dragover", (e) => {
      e.preventDefault();
      dz.classList.add("dragover");
    });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      loadOvpnFile(e.dataTransfer.files?.[0]);
    });
    fi.addEventListener("change", () => loadOvpnFile(fi.files?.[0]));

    ["#opt-keep-dns", "#opt-no-pull", "#opt-allow-scripts", "#opt-lab-cidrs", "#opt-keep-lan"].forEach((s) => {
      $(s).addEventListener("change", inspectCurrentOvpn);
    });

    $("#btn-preview-ovpn").addEventListener("click", () => {
      if (state.sanitized?.output_text) {
        renderModal(`Sanitized: ${state.ovpnName || "profile.ovpn"}`, state.sanitized.output_text);
      }
    });

    $("#btn-download-split").addEventListener("click", () => {
      if (!state.sanitized?.output_text) {
        toast("Import an .ovpn file first", "warn");
        return;
      }
      const base = (state.ovpnName || "profile.ovpn").replace(/\.ovpn$/i, "");
      downloadText(`${base}-split.ovpn`, state.sanitized.output_text);
      toast(`Saved ${base}-split.ovpn`, "ok");
    });

    $("#btn-dry-run").addEventListener("click", async () => {
      if (!state.ovpnRaw) return toast("Import an .ovpn file first", "warn");
      try {
        await api("/api/client/connect", {
          method: "POST",
          body: { ...currentClientPayload(), dry_run: true },
        });
        toast("Dry-run passed", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-connect").addEventListener("click", async () => {
      if (!state.ovpnRaw) return toast("Import an .ovpn file first", "warn");
      try {
        await api("/api/client/connect", {
          method: "POST",
          body: { ...currentClientPayload(), dry_run: false },
        });
        toast("Launching OpenVPN...", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-disconnect").addEventListener("click", async () => {
      try {
        await api("/api/client/disconnect", { method: "POST" });
        toast("Disconnected", "ok");
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-copy-logs").addEventListener("click", () => {
      const txt = state.logs.map((l) => `[${l.ts}] ${l.level} ${l.text}`).join("\n");
      navigator.clipboard?.writeText(txt);
      toast("Logs copied", "ok");
    });
    $("#btn-clear-logs").addEventListener("click", () => {
      state.logs = [];
      renderLogs();
    });

    // Server actions
    $("#btn-srv-load").addEventListener("click", loadServer);
    $("#btn-srv-open-dir").addEventListener("click", async () => {
      try {
        await api("/api/open-folder", { method: "POST", body: { path: $("#srv-dir").value.trim() } });
      } catch (err) {
        toast(err.message, "err");
      }
    });
    $("#btn-srv-init").addEventListener("click", async () => {
      const host = $("#srv-host").value.trim();
      if (!host) return toast("Enter Host / IP first", "warn");
      if (state.serverData?.exists && !state.pendingReinit) {
        state.pendingReinit = true;
        $("#btn-srv-init").textContent =
          state.lang === "th" ? "ยืนยันสร้างทับ CA เดิม" : "Confirm Overwrite CA";
        toast(
          state.lang === "th"
            ? "กดอีกครั้งภายใน 5 วิ เพื่อสร้าง CA/Server ใหม่ทับของเดิม"
            : "Click again within 5s to overwrite existing CA & keys",
          "warn"
        );
        setTimeout(() => {
          state.pendingReinit = false;
          $("#btn-srv-init").textContent = t("srv.initBtn");
        }, 5000);
        return;
      }
      state.pendingReinit = false;
      $("#btn-srv-init").textContent = t("srv.initBtn");
      try {
        const res = await api("/api/server/init", {
          method: "POST",
          body: {
            dir: $("#srv-dir").value.trim(),
            public_host: host,
            port: Number($("#srv-port").value || 1194),
            proto: $("#srv-proto").value,
            vpn_subnet: $("#srv-vpn-sub").value.trim(),
            lab_cidrs: splitCsv($("#srv-lab-cidrs").value),
            interface: $("#srv-iface").value.trim(),
            key_type: $("#srv-keytype").value,
            nat: $("#srv-nat").checked,
            client_to_client: $("#srv-c2c").checked,
            force: !!state.serverData?.exists,
          },
        });
        toast(
          res.overlaps?.length
            ? "Server initialized (warning: subnet overlap!)"
            : "Server & PKI initialized!",
          res.overlaps?.length ? "warn" : "ok"
        );
        await loadServer();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#btn-srv-conf").addEventListener("click", () => {
      if (state.serverData?.server_conf) renderModal("server.conf", state.serverData.server_conf);
    });
    $("#btn-srv-fw").addEventListener("click", () => {
      if (state.serverData?.firewall_script)
        renderModal("apply-firewall.sh (Linux)", state.serverData.firewall_script);
    });

    $("#btn-add-client").addEventListener("click", async () => {
      const name = $("#new-client-name").value.trim();
      if (!name) return toast("Enter client name first", "warn");
      try {
        await api("/api/server/add-client", {
          method: "POST",
          body: {
            dir: $("#srv-dir").value.trim(),
            name,
            ip: $("#new-client-ip").value.trim() || null,
            days: Number($("#new-client-days").value || 365),
          },
        });
        $("#new-client-name").value = "";
        $("#new-client-ip").value = "";
        toast(`Issued ${name}.ovpn`, "ok");
        await loadServer();
      } catch (err) {
        toast(err.message, "err");
      }
    });

    $("#srv-clients-tbody").addEventListener("click", async (e) => {
      const dl = e.target.closest("[data-download-client]");
      if (dl) {
        const name = dl.dataset.downloadClient;
        const sdir = $("#srv-dir").value.trim();
        window.location.href = `/api/server/client-ovpn?dir=${encodeURIComponent(sdir)}&name=${encodeURIComponent(
          name
        )}&token=${encodeURIComponent(TOKEN)}`;
        return;
      }
      const rev = e.target.closest("[data-revoke]");
      if (rev) {
        state.pendingRevoke = rev.dataset.revoke;
        loadServer();
        setTimeout(() => {
          if (state.pendingRevoke === rev.dataset.revoke) {
            state.pendingRevoke = null;
            loadServer();
          }
        }, 5000);
        return;
      }
      const cnf = e.target.closest("[data-confirm-revoke]");
      if (cnf) {
        const name = cnf.dataset.confirmRevoke;
        state.pendingRevoke = null;
        try {
          await api("/api/server/revoke", {
            method: "POST",
            body: { dir: $("#srv-dir").value.trim(), name },
          });
          toast(`Revoked ${name} and rebuilt CRL`, "warn");
          await loadServer();
        } catch (err) {
          toast(err.message, "err");
        }
      }
    });

    // Ping & Doctor
    $("#btn-run-ping").addEventListener("click", () => runPing(splitCsv($("#ping-targets-input").value)));
    $("#btn-run-doctor").addEventListener("click", runDoctor);
    $("#doctor-list").addEventListener("click", (e) => {
      const cp = e.target.closest("[data-copy-text]");
      if (cp) {
        navigator.clipboard?.writeText(cp.dataset.copyText);
        toast("Command copied", "ok");
      }
    });

    // Modal
    $("#modal-close").addEventListener("click", closeModal);
    $("#modal-copy").addEventListener("click", () => {
      navigator.clipboard?.writeText(state.modalText);
      toast("Copied to clipboard", "ok");
    });
    $("#modal").addEventListener("click", (e) => {
      if (e.target.id === "modal") closeModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeModal();
    });
  }

  async function init() {
    applyI18n();
    bindEvents();
    await refreshBootstrap();
    startEventStream();
    runDoctor();
  }

  init();
})();
