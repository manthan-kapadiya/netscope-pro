/**
 * NetScope Pro - Web Dashboard Client
 * Real-time scanning, device classification, open ports probing, label manager, and export.
 */

let allDevices = [];
let currentFilter = "all";
let currentSearch = "";

document.addEventListener("DOMContentLoaded", () => {
  initEventListeners();
  loadLatestScan();
});

function initEventListeners() {
  const btnScan = document.getElementById("btn-scan");
  const btnQuickScan = document.getElementById("btn-quick-scan");
  const targetInput = document.getElementById("target-input");

  if (btnScan) {
    btnScan.addEventListener("click", () => {
      startScan(targetInput.value.trim());
    });
  }

  if (btnQuickScan) {
    btnQuickScan.addEventListener("click", () => {
      const defaultCidr = targetInput.value.trim();
      let quickTarget = defaultCidr;
      if (defaultCidr.includes("/")) {
        const base = defaultCidr.split("/")[0];
        const prefix = base.substring(0, base.lastIndexOf("."));
        quickTarget = `${prefix}.1-25`;
      }
      targetInput.value = quickTarget;
      startScan(quickTarget);
    });
  }

  // Export dropdown click & toggle controls (prevents vanishing on hover/move)
  const btnExport = document.getElementById("btn-export");
  const exportMenu = document.getElementById("export-menu");
  if (btnExport && exportMenu) {
    btnExport.addEventListener("click", (e) => {
      e.stopPropagation();
      exportMenu.classList.toggle("show");
    });

    document.addEventListener("click", (e) => {
      if (!btnExport.contains(e.target) && !exportMenu.contains(e.target)) {
        exportMenu.classList.remove("show");
      }
    });

    // Close dropdown when export link is clicked
    exportMenu.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        exportMenu.classList.remove("show");
      });
    });
  }

  // Search input
  const searchInput = document.getElementById("search-input");
  if (searchInput) {
    searchInput.addEventListener("input", (e) => {
      currentSearch = e.target.value.toLowerCase().trim();
      renderDevicesTable();
    });
  }

  // Filter pills
  const pills = document.querySelectorAll(".pill");
  pills.forEach((pill) => {
    pill.addEventListener("click", () => {
      pills.forEach((p) => p.classList.remove("active"));
      pill.classList.add("active");
      currentFilter = pill.getAttribute("data-filter");
      renderDevicesTable();
    });
  });

  // Device Inspection Modal controls
  const deviceModal = document.getElementById("device-modal");
  const btnModalClose = document.getElementById("btn-modal-close");
  const btnModalDone = document.getElementById("btn-modal-done");
  const btnCopyJson = document.getElementById("btn-copy-json");

  [btnModalClose, btnModalDone].forEach((btn) => {
    if (btn && deviceModal) {
      btn.addEventListener("click", () => {
        deviceModal.style.display = "none";
      });
    }
  });

  if (deviceModal) {
    window.addEventListener("click", (e) => {
      if (e.target === deviceModal) {
        deviceModal.style.display = "none";
      }
    });
  }

  if (btnCopyJson) {
    btnCopyJson.addEventListener("click", () => {
      const jsonText = document.getElementById("modal-json").innerText;
      navigator.clipboard.writeText(jsonText).then(() => {
        btnCopyJson.innerText = "Copied!";
        setTimeout(() => {
          btnCopyJson.innerText = "Copy JSON";
        }, 1500);
      });
    });
  }

  // Device Label & Brand Modal controls
  const labelModal = document.getElementById("label-modal");
  const btnLabelClose = document.getElementById("btn-label-close");
  const btnLabelCancel = document.getElementById("btn-label-cancel");
  const btnLabelSave = document.getElementById("btn-label-save");

  [btnLabelClose, btnLabelCancel].forEach((btn) => {
    if (btn && labelModal) {
      btn.addEventListener("click", () => {
        labelModal.style.display = "none";
      });
    }
  });

  if (labelModal) {
    window.addEventListener("click", (e) => {
      if (e.target === labelModal) {
        labelModal.style.display = "none";
      }
    });
  }

  // Preset quick buttons (Samsung, Realme, iPhone, Xiaomi, OnePlus, HP Victus)
  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const vendor = btn.getAttribute("data-vendor") || "";
      const name = btn.getAttribute("data-name") || "";
      const devType = btn.getAttribute("data-type") || "";

      const vendorInput = document.getElementById("label-vendor-input");
      const nameInput = document.getElementById("label-name-input");
      const typeInput = document.getElementById("label-type-input");

      if (vendorInput) vendorInput.value = vendor;
      if (nameInput) nameInput.value = name;
      if (typeInput) {
        // Try selecting matching option or fallback to Smartphone
        let matched = false;
        for (let i = 0; i < typeInput.options.length; i++) {
          if (typeInput.options[i].value === devType) {
            typeInput.selectedIndex = i;
            matched = true;
            break;
          }
        }
        if (!matched && devType.toLowerCase().includes("phone")) {
          typeInput.value = "Smartphone (Mobile Device)";
        } else if (!matched && devType.toLowerCase().includes("laptop")) {
          typeInput.value = "Desktop/Laptop (Windows)";
        }
      }
    });
  });

  if (btnLabelSave) {
    btnLabelSave.addEventListener("click", saveDeviceLabel);
  }
}

async function loadLatestScan() {
  try {
    const res = await fetch("/api/latest");
    const data = await res.json();
    if (data.success && data.devices && data.devices.length > 0) {
      allDevices = data.devices;
      updateKpis(data.devices);
      renderDevicesTable();
      const statusText = document.getElementById("status-text");
      if (statusText) {
        statusText.innerText = `Last scan: ${data.last_scan_time || "Recent"}`;
      }
    }
  } catch (err) {
    console.warn("Could not load previous scan results:", err);
  }
}

async function startScan(target) {
  const btnScan = document.getElementById("btn-scan");
  const btnScanText = document.getElementById("btn-scan-text");
  const spinner = document.getElementById("scan-spinner");
  const statusText = document.getElementById("status-text");
  const timeoutVal = parseFloat(document.getElementById("timeout-select").value);
  const enableOnline = document.getElementById("chk-online").checked;

  btnScan.disabled = true;
  spinner.style.display = "inline-block";
  btnScanText.innerText = "Scanning Network...";
  statusText.innerText = "Probing hosts, scanning open ports & identifying protocols...";

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: target,
        timeout: timeoutVal,
        enable_online: enableOnline
      })
    });

    const data = await response.json();

    if (data.success) {
      allDevices = data.devices || [];
      updateKpis(allDevices);
      renderDevicesTable();
      statusText.innerText = `Scan completed in ${data.duration_seconds}s (${data.device_count} devices found)`;
    } else {
      statusText.innerText = `Error: ${data.error}`;
      alert(`Scan failed: ${data.error}`);
    }
  } catch (err) {
    statusText.innerText = "Network scan request failed";
    alert(`Request error: ${err.message}`);
  } finally {
    btnScan.disabled = false;
    spinner.style.display = "none";
    btnScanText.innerText = "Start Network Scan";
  }
}

function updateKpis(devices) {
  const total = devices.length;
  const vendors = devices.filter(
    (d) => d.vendor && d.vendor !== "Unknown" && !d.vendor.includes("Randomized")
  ).length;
  const portsCount = devices.filter(
    (d) => d.open_ports && d.open_ports.length > 0
  ).length;
  const owners = devices.filter(
    (d) => d.owner && d.owner !== "Not available" && d.owner !== "Unknown"
  ).length;

  const kpiTotal = document.getElementById("kpi-total");
  const kpiVendors = document.getElementById("kpi-vendors");
  const kpiPorts = document.getElementById("kpi-ports");
  const kpiOwners = document.getElementById("kpi-owners");

  if (kpiTotal) kpiTotal.innerText = total;
  if (kpiVendors) kpiVendors.innerText = vendors;
  if (kpiPorts) kpiPorts.innerText = portsCount;
  if (kpiOwners) kpiOwners.innerText = owners;
}

function getPortBadgeClass(port, service) {
  if ([80, 443, 8080, 8443, 8000].includes(port)) return "port-web";
  if ([135, 137, 138, 139, 445, 3389, 5357].includes(port)) return "port-smb";
  if ([21, 22, 23, 53].includes(port)) return "port-net";
  if ([5000, 7000, 8008, 8009].includes(port)) return "port-media";
  if ([515, 631, 9100].includes(port)) return "port-print";
  return "port-default";
}

function renderDevicesTable() {
  const tbody = document.getElementById("devices-tbody");
  if (!tbody) return;
  tbody.innerHTML = "";

  const filtered = allDevices.filter((dev) => {
    const typeLower = (dev.device_type || "").toLowerCase();
    const vendorLower = (dev.vendor || "").toLowerCase();
    const ports = dev.open_ports || [];

    // Filter Pills
    if (currentFilter === "open-ports" && ports.length === 0) {
      return false;
    }
    if (currentFilter === "computer" && !typeLower.includes("desktop") && !typeLower.includes("laptop") && !typeLower.includes("workstation") && !typeLower.includes("windows")) {
      return false;
    }
    if (currentFilter === "mobile" && !typeLower.includes("phone") && !typeLower.includes("tablet") && !typeLower.includes("mobile") && !typeLower.includes("samsung") && !typeLower.includes("realme") && !typeLower.includes("apple") && !typeLower.includes("iphone")) {
      return false;
    }
    if (currentFilter === "media" && !typeLower.includes("tv") && !typeLower.includes("media") && !typeLower.includes("cast")) {
      return false;
    }
    if (currentFilter === "iot" && !typeLower.includes("iot") && !typeLower.includes("smart home") && !typeLower.includes("controller")) {
      return false;
    }
    if (currentFilter === "infra" && !typeLower.includes("infrastructure") && !typeLower.includes("router") && !typeLower.includes("switch") && !typeLower.includes("gateway")) {
      return false;
    }
    if (currentFilter === "printer" && !typeLower.includes("printer")) {
      return false;
    }
    if (currentFilter === "random" && !vendorLower.includes("random") && !vendorLower.includes("private")) {
      return false;
    }

    // Search query
    if (currentSearch) {
      const matchIp = (dev.ip || "").toLowerCase().includes(currentSearch);
      const matchMac = (dev.mac || "").toLowerCase().includes(currentSearch);
      const matchVendor = (dev.vendor || "").toLowerCase().includes(currentSearch);
      const matchHost = (dev.hostname || "").toLowerCase().includes(currentSearch);
      const matchType = (dev.device_type || "").toLowerCase().includes(currentSearch);
      const matchOwner = (dev.owner || "").toLowerCase().includes(currentSearch);
      const matchPorts = (dev.open_ports || []).some((p) => String(p).includes(currentSearch));
      const matchServices = (dev.services || []).some((s) => s.toLowerCase().includes(currentSearch));
      return matchIp || matchMac || matchVendor || matchHost || matchType || matchOwner || matchPorts || matchServices;
    }

    return true;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `
      <tr class="empty-state">
        <td colspan="8">
          <div class="empty-content">
            <p>No matching devices found</p>
            <span>Try adjusting your search query or filter category.</span>
          </div>
        </td>
      </tr>
    `;
    return;
  }

  filtered.forEach((dev, idx) => {
    const tr = document.createElement("tr");

    // Confidence badge style
    let confClass = "badge-na";
    if (dev.vendor_confidence === "High") confClass = "badge-high";
    else if (dev.vendor_confidence === "Medium") confClass = "badge-medium";

    const isRandomized = dev.vendor.includes("Randomized");
    const vendorBadge = isRandomized
      ? `<span class="badge badge-random">Private MAC</span>`
      : `<span class="badge ${confClass}">${escapeHtml(dev.vendor_confidence)}</span>`;

    // Hostname display
    const hostDisplay = dev.hostname && dev.hostname !== "Not available"
      ? `<div class="mono" style="font-weight:600; color:#38bdf8;">${escapeHtml(dev.hostname)}</div>
         <span style="font-size:11px; color:#64748b;">${escapeHtml(dev.hostname_source || "")}</span>`
      : `<span style="color:#64748b; font-style:italic;">Not available</span>`;

    // Open Ports display
    let portsDisplay = "";
    if (dev.open_ports && dev.open_ports.length > 0) {
      const badges = dev.open_ports.map((p, i) => {
        const sName = (dev.services && dev.services[i]) ? dev.services[i] : "";
        const badgeClass = getPortBadgeClass(p, sName);
        return `<span class="port-badge ${badgeClass}">${p} ${sName}</span>`;
      });
      portsDisplay = `<div class="port-list">${badges.join("")}</div>`;
    } else {
      portsDisplay = `<span style="color:#64748b; font-size:12px;">None detected</span>`;
    }

    // Owner display
    let ownerDisplay = "";
    if (dev.owner && dev.owner !== "Not available") {
      ownerDisplay = `
        <div style="font-weight:600; color:#34d399;">${escapeHtml(dev.owner)}</div>
        <span style="font-size:11px; color:#64748b;">${escapeHtml(dev.owner_source || "")}</span>
      `;
    } else {
      const reasonHint = dev.owner_reason ? dev.owner_reason.split(".")[0] : "Not available";
      ownerDisplay = `<span style="color:#64748b; font-size:12px;" title="${escapeHtml(dev.owner_reason || '')}">${escapeHtml(reasonHint)}</span>`;
    }

    tr.innerHTML = `
      <td style="color:#64748b; font-size:12px;">${idx + 1}</td>
      <td>
        <div class="ip-cell">
          <span class="status-dot"></span>
          <span class="mono" style="font-weight:600;">${escapeHtml(dev.ip)}</span>
        </div>
      </td>
      <td>
        <div class="vendor-wrap">
          <div style="display:flex; align-items:center; gap:6px;">
            <span class="vendor-name">${escapeHtml(dev.vendor)}</span>
            ${vendorBadge}
          </div>
          <span class="mac-addr mono">${escapeHtml(dev.mac)}</span>
        </div>
      </td>
      <td>${hostDisplay}</td>
      <td>
        <span class="badge badge-type">${escapeHtml(dev.device_type)}</span>
      </td>
      <td>${portsDisplay}</td>
      <td>${ownerDisplay}</td>
      <td>
        <div class="actions-cell">
          <button class="btn-inspect" data-ip="${escapeHtml(dev.ip)}">Inspect</button>
          <button class="btn-label" data-ip="${escapeHtml(dev.ip)}" title="Assign custom brand, owner or name">🏷️ Label</button>
        </div>
      </td>
    `;

    tbody.appendChild(tr);
  });

  // Attach modal inspect triggers
  document.querySelectorAll(".btn-inspect").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ip = btn.getAttribute("data-ip");
      const dev = allDevices.find((d) => d.ip === ip);
      if (dev) showInspectionModal(dev);
    });
  });

  // Attach modal label triggers
  document.querySelectorAll(".btn-label").forEach((btn) => {
    btn.addEventListener("click", () => {
      const ip = btn.getAttribute("data-ip");
      const dev = allDevices.find((d) => d.ip === ip);
      if (dev) showLabelModal(dev);
    });
  });
}

function showInspectionModal(dev) {
  const modal = document.getElementById("device-modal");
  if (!modal) return;

  document.getElementById("modal-title").innerText = `Device: ${dev.ip}`;
  document.getElementById("modal-ip-badge").innerText = dev.mac;

  document.getElementById("modal-mac").innerText = dev.mac;
  document.getElementById("modal-vendor").innerText = dev.vendor;
  document.getElementById("modal-vendor-src").innerText = `${dev.vendor_source} (${dev.vendor_confidence})`;
  document.getElementById("modal-hostname").innerText = dev.hostname;
  document.getElementById("modal-device-type").innerText = dev.device_type;
  document.getElementById("modal-owner").innerText = dev.owner;
  document.getElementById("modal-owner-reason").innerText = dev.owner_reason || dev.owner_source || "N/A";

  // Ports display in modal
  const portsList = (dev.open_ports && dev.open_ports.length > 0)
    ? dev.open_ports.map((p, i) => `${p} (${dev.services ? dev.services[i] : 'TCP'})`).join(", ")
    : "None detected";
  document.getElementById("modal-ports").innerText = portsList;

  const methodsContainer = document.getElementById("modal-methods");
  methodsContainer.innerHTML = "";
  if (dev.identification_methods_tried && dev.identification_methods_tried.length > 0) {
    dev.identification_methods_tried.forEach((m) => {
      const tag = document.createElement("span");
      tag.className = "method-tag";
      tag.innerText = m;
      methodsContainer.appendChild(tag);
    });
  } else {
    methodsContainer.innerHTML = "<span style='color:#64748b;'>No recorded methods</span>";
  }

  document.getElementById("modal-json").innerText = JSON.stringify(dev, null, 2);
  modal.style.display = "flex";
}

function showLabelModal(dev) {
  const modal = document.getElementById("label-modal");
  if (!modal) return;

  document.getElementById("label-ip-badge").innerText = `${dev.ip} (${dev.mac})`;
  document.getElementById("label-mac-input").value = dev.mac;

  // Prepopulate vendor if already known and not "Randomized"
  const vendorInput = document.getElementById("label-vendor-input");
  if (vendorInput) {
    vendorInput.value = (dev.vendor && !dev.vendor.includes("Randomized") && dev.vendor !== "Unknown")
      ? dev.vendor
      : "";
  }

  // Prepopulate model/name
  const nameInput = document.getElementById("label-name-input");
  if (nameInput) {
    nameInput.value = (dev.hostname && dev.hostname !== "Not available") ? dev.hostname : "";
  }

  // Prepopulate owner
  const ownerInput = document.getElementById("label-owner-input");
  if (ownerInput) {
    ownerInput.value = (dev.owner && dev.owner !== "Not available") ? dev.owner : "";
  }

  // Prepopulate device type
  const typeSelect = document.getElementById("label-type-input");
  if (typeSelect && dev.device_type) {
    for (let i = 0; i < typeSelect.options.length; i++) {
      if (typeSelect.options[i].value === dev.device_type) {
        typeSelect.selectedIndex = i;
        break;
      }
    }
  }

  modal.style.display = "flex";
}

async function saveDeviceLabel() {
  const mac = document.getElementById("label-mac-input").value.trim();
  const vendor = document.getElementById("label-vendor-input").value.trim();
  const name = document.getElementById("label-name-input").value.trim();
  const owner = document.getElementById("label-owner-input").value.trim();
  const deviceType = document.getElementById("label-type-input").value;
  const btnSave = document.getElementById("btn-label-save");

  if (!mac) {
    alert("MAC address is missing.");
    return;
  }

  btnSave.disabled = true;
  btnSave.innerText = "Saving...";

  try {
    const res = await fetch("/api/labels", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mac: mac,
        vendor: vendor,
        name: name,
        owner: owner,
        device_type: deviceType
      })
    });

    const data = await res.json();
    if (data.success) {
      // Update local allDevices array
      const normMac = mac.toUpperCase().replace(/[:-]/g, "");
      allDevices.forEach((dev) => {
        const dNorm = (dev.mac || "").toUpperCase().replace(/[:-]/g, "");
        if (dNorm === normMac) {
          if (vendor) {
            dev.vendor = vendor;
            dev.vendor_source = "Custom User Label";
            dev.vendor_confidence = "High";
          }
          if (name) {
            dev.hostname = name;
            dev.hostname_source = "Custom User Label";
          }
          if (owner) {
            dev.owner = owner;
            dev.owner_source = "Custom User Label";
          }
          if (deviceType) {
            dev.device_type = deviceType;
          }
        }
      });

      updateKpis(allDevices);
      renderDevicesTable();

      const modal = document.getElementById("label-modal");
      if (modal) modal.style.display = "none";
    } else {
      alert(`Could not save label: ${data.error}`);
    }
  } catch (err) {
    alert(`Request error saving label: ${err.message}`);
  } finally {
    btnSave.disabled = false;
    btnSave.innerText = "Save Label";
  }
}

function escapeHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}
