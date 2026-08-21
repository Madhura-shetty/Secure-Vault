const encryptFileInput = document.getElementById("encryptFileInput");
const encryptBtn = document.getElementById("encryptBtn");
const encryptStatus = document.getElementById("encryptStatus");

const decryptFileInput = document.getElementById("decryptFileInput");
const decryptBtn = document.getElementById("decryptBtn");
const decryptStatus = document.getElementById("decryptStatus");

function setStatus(el, message, type) {
  el.textContent = message;
  el.className = "status" + (type ? " " + type : "");
}

function downloadBlob(blob, filename) {
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.URL.revokeObjectURL(url);
}

function extractFilenameFromHeader(response, fallback) {
  const disposition = response.headers.get("Content-Disposition");
  if (disposition) {
    const match = disposition.match(/filename="?([^"]+)"?/);
    if (match && match[1]) return match[1];
  }
  return fallback;
}

encryptBtn.addEventListener("click", async () => {
  const file = encryptFileInput.files[0];
  if (!file) {
    setStatus(encryptStatus, "Please choose a file first.", "error");
    return;
  }

  const formData = new FormData();
  formData.append("file", file);

  encryptBtn.disabled = true;
  setStatus(encryptStatus, "Encrypting...", "loading");

  try {
    const response = await fetch("/api/encrypt", {
      method: "POST",
      body: formData,
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Encryption failed.");
    }

    const blob = await response.blob();
    const filename = extractFilenameFromHeader(response, file.name + ".svenc");
    downloadBlob(blob, filename);
    setStatus(encryptStatus, "Encryption successful. File downloaded: " + filename, "success");
  } catch (err) {
    setStatus(encryptStatus, err.message, "error");
  } finally {
    encryptBtn.disabled = false;
  }
});

decryptBtn.addEventListener("click", async () => {
  const file = decryptFileInput.files[0];
  if (!file) {
    setStatus(decryptStatus, "Please choose an encrypted (.svenc) file first.", "error");
    return;
  }

  const formData = new FormData();
  formData.append("file", file);

  decryptBtn.disabled = true;
  setStatus(decryptStatus, "Decrypting...", "loading");

  try {
    const response = await fetch("/api/decrypt", {
      method: "POST",
      body: formData,
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Decryption failed.");
    }

    const blob = await response.blob();
    const filename = extractFilenameFromHeader(response, file.name.replace(/\.svenc$/, ""));
    downloadBlob(blob, filename);
    setStatus(decryptStatus, "Decryption successful. File downloaded: " + filename, "success");
  } catch (err) {
    setStatus(decryptStatus, err.message, "error");
  } finally {
    decryptBtn.disabled = false;
  }
});
