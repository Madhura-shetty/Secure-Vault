// ---------- helpers ----------

function formatFileSize(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / (1024 * 1024)).toFixed(2) + " MB";
}

function extractFilenameFromHeader(response, fallback) {
  const disposition = response.headers.get("Content-Disposition");
  if (disposition) {
    const match = disposition.match(/filename="?([^"]+)"?/);
    if (match && match[1]) return match[1];
  }
  return fallback;
}

function iconCheck() {
  return '<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">' +
    '<circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="1.6"/>' +
    '<path d="M8 12.3L10.6 15L16 9" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>' +
    '</svg>';
}

function iconCross() {
  return '<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">' +
    '<circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="1.6"/>' +
    '<path d="M9 9L15 15M15 9L9 15" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>' +
    '</svg>';
}

function iconShield() {
  return '<svg viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">' +
    '<path d="M12 2.5L4.5 5.8V11C4.5 16 7.6 20.4 12 21.5C16.4 20.4 19.5 16 19.5 11V5.8L12 2.5Z" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/>' +
    '</svg>';
}

/**
 * Renders a result card (loading / success / error / neutral) into a
 * container, optionally with a download link.
 */
function renderResult(container, { kind, title, desc, downloadUrl, downloadName, downloadLabel }) {
  const iconMap = { success: iconCheck(), error: iconCross(), neutral: iconShield() };
  const icon = iconMap[kind] || iconMap.neutral;

  let html = `
    <div class="result-card is-${kind}">
      <div class="result-icon">${icon}</div>
      <div class="result-body">
        <p class="result-title">${title}</p>
        <p class="result-desc">${desc}</p>
        ${downloadUrl ? `
          <div class="result-download">
            <a class="btn" href="${downloadUrl}" download="${downloadName}">${downloadLabel || "Download File"}</a>
          </div>` : ""}
      </div>
    </div>`;
  container.innerHTML = html;
}

function renderLoading(container, message) {
  container.innerHTML = `
    <div class="result-card is-neutral">
      <div class="result-icon"><span class="btn-spinner" style="border-top-color:var(--cyan); border-color: rgba(255,255,255,0.15);"></span></div>
      <div class="result-body">
        <p class="result-title">${message}</p>
      </div>
    </div>`;
}

function clearResult(container) {
  container.innerHTML = "";
}

// ---------- generic dropzone wiring ----------

function wireDropzone({ dropzone, input, emptyState, fileInfo, fileNameEl, fileMetaEl, clearBtn, onFileSelected, onFileCleared }) {
  function selectFile(file) {
    if (!file) return;
    emptyState.hidden = true;
    fileInfo.hidden = false;
    fileNameEl.textContent = file.name;
    fileMetaEl.textContent = formatFileSize(file.size) + (file.type ? " \u00b7 " + file.type : "");
    onFileSelected(file);
  }

  function clearFile() {
    input.value = "";
    emptyState.hidden = false;
    fileInfo.hidden = true;
    onFileCleared();
  }

  dropzone.addEventListener("click", (e) => {
    if (e.target === clearBtn) return;
    input.click();
  });

  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      input.click();
    }
  });

  input.addEventListener("change", () => {
    selectFile(input.files[0]);
  });

  ["dragenter", "dragover"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
  });

  ["dragleave", "drop"].forEach((evt) => {
    dropzone.addEventListener(evt, (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
    });
  });

  dropzone.addEventListener("drop", (e) => {
    const file = e.dataTransfer.files[0];
    if (file) {
      // Reflect the dropped file into the actual input so the same
      // FormData logic works for click-to-browse and drag-and-drop.
      const dt = new DataTransfer();
      dt.items.add(file);
      input.files = dt.files;
      selectFile(file);
    }
  });

  clearBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    clearFile();
  });

  return { clearFile };
}

// ---------- ENCRYPT ----------

const encryptDropzone = document.getElementById("encryptDropzone");
const encryptFileInput = document.getElementById("encryptFileInput");
const encryptDropzoneEmpty = document.getElementById("encryptDropzoneEmpty");
const encryptFileInfo = document.getElementById("encryptFileInfo");
const encryptFileName = document.getElementById("encryptFileName");
const encryptFileMeta = document.getElementById("encryptFileMeta");
const encryptFileClear = document.getElementById("encryptFileClear");
const encryptBtn = document.getElementById("encryptBtn");
const encryptResultArea = document.getElementById("encryptResultArea");

let selectedEncryptFile = null;

wireDropzone({
  dropzone: encryptDropzone,
  input: encryptFileInput,
  emptyState: encryptDropzoneEmpty,
  fileInfo: encryptFileInfo,
  fileNameEl: encryptFileName,
  fileMetaEl: encryptFileMeta,
  clearBtn: encryptFileClear,
  onFileSelected: (file) => {
    selectedEncryptFile = file;
    encryptBtn.disabled = false;
    clearResult(encryptResultArea);
  },
  onFileCleared: () => {
    selectedEncryptFile = null;
    encryptBtn.disabled = true;
    clearResult(encryptResultArea);
  },
});

encryptBtn.addEventListener("click", async () => {
  if (!selectedEncryptFile) return;

  const formData = new FormData();
  formData.append("file", selectedEncryptFile);

  encryptBtn.disabled = true;
  encryptBtn.querySelector(".btn-label").textContent = "Encrypting...";
  encryptBtn.querySelector(".btn-spinner").hidden = false;
  renderLoading(encryptResultArea, "Encrypting your file...");

  try {
    const response = await fetch("/api/encrypt", { method: "POST", body: formData });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Encryption failed.");
    }

    const blob = await response.blob();
    const filename = extractFilenameFromHeader(response, selectedEncryptFile.name + ".svenc");
    const url = window.URL.createObjectURL(blob);

    renderResult(encryptResultArea, {
      kind: "success",
      title: "File Encrypted Successfully",
      desc: "Your file has been secured using AES encryption and the AES key has been protected using RSA.",
      downloadUrl: url,
      downloadName: filename,
      downloadLabel: "Download Encrypted File",
    });
  } catch (err) {
    renderResult(encryptResultArea, {
      kind: "error",
      title: "Encryption Failed",
      desc: err.message || "Something went wrong while encrypting this file.",
    });
  } finally {
    encryptBtn.disabled = !selectedEncryptFile;
    encryptBtn.querySelector(".btn-label").textContent = "Encrypt File";
    encryptBtn.querySelector(".btn-spinner").hidden = true;
  }
});

// ---------- DECRYPT ----------

const decryptDropzone = document.getElementById("decryptDropzone");
const decryptFileInput = document.getElementById("decryptFileInput");
const decryptDropzoneEmpty = document.getElementById("decryptDropzoneEmpty");
const decryptFileInfo = document.getElementById("decryptFileInfo");
const decryptFileName = document.getElementById("decryptFileName");
const decryptFileMeta = document.getElementById("decryptFileMeta");
const decryptFileClear = document.getElementById("decryptFileClear");
const decryptBtn = document.getElementById("decryptBtn");
const decryptResultArea = document.getElementById("decryptResultArea");

let selectedDecryptFile = null;

wireDropzone({
  dropzone: decryptDropzone,
  input: decryptFileInput,
  emptyState: decryptDropzoneEmpty,
  fileInfo: decryptFileInfo,
  fileNameEl: decryptFileName,
  fileMetaEl: decryptFileMeta,
  clearBtn: decryptFileClear,
  onFileSelected: (file) => {
    selectedDecryptFile = file;
    decryptBtn.disabled = false;
    clearResult(decryptResultArea);
  },
  onFileCleared: () => {
    selectedDecryptFile = null;
    decryptBtn.disabled = true;
    clearResult(decryptResultArea);
  },
});

decryptBtn.addEventListener("click", async () => {
  if (!selectedDecryptFile) return;

  const formData = new FormData();
  formData.append("file", selectedDecryptFile);

  decryptBtn.disabled = true;
  decryptBtn.querySelector(".btn-label").textContent = "Decrypting...";
  decryptBtn.querySelector(".btn-spinner").hidden = false;
  renderLoading(decryptResultArea, "Decrypting and verifying integrity...");

  try {
    const response = await fetch("/api/decrypt", { method: "POST", body: formData });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Decryption failed.");
    }

    const integrityVerified = response.headers.get("X-Integrity-Verified") === "true";
    const blob = await response.blob();
    const filename = extractFilenameFromHeader(response, selectedDecryptFile.name.replace(/\.svenc$/, ""));
    const url = window.URL.createObjectURL(blob);

    // Build a two-part result: decryption success, then the SHA-256
    // integrity outcome shown as its own distinct card.
    decryptResultArea.innerHTML = "";

    const successCard = document.createElement("div");
    renderResult(successCard, {
      kind: "success",
      title: "File Decrypted Successfully",
      desc: "The AES key was recovered using RSA and the file has been decrypted.",
      downloadUrl: url,
      downloadName: filename,
      downloadLabel: "Download Decrypted File",
    });
    decryptResultArea.appendChild(successCard.firstElementChild);

    const integrityCard = document.createElement("div");
    if (integrityVerified) {
      renderResult(integrityCard, {
        kind: "success",
        title: "\u2713 Integrity Verified",
        desc: "SHA-256 verification successful. The recovered file matches the original file.",
      });
    } else {
      renderResult(integrityCard, {
        kind: "error",
        title: "\u2715 Integrity Verification Failed",
        desc: "Warning: The recovered file does not match the original integrity hash.",
      });
    }
    decryptResultArea.appendChild(integrityCard.firstElementChild);
  } catch (err) {
    renderResult(decryptResultArea, {
      kind: "error",
      title: "Decryption Failed",
      desc: err.message || "Something went wrong while decrypting this file.",
    });
  } finally {
    decryptBtn.disabled = !selectedDecryptFile;
    decryptBtn.querySelector(".btn-label").textContent = "Decrypt File";
    decryptBtn.querySelector(".btn-spinner").hidden = true;
  }
});

// ---------- hero CTA ----------

document.getElementById("heroCta").addEventListener("click", () => {
  document.getElementById("encrypt").scrollIntoView({ behavior: "smooth", block: "start" });
});
