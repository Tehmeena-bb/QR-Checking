const uploadForm = document.querySelector("#upload-form");
const imageInput = document.querySelector("#qr-image");
const chooseImageButton = document.querySelector("#choose-image");
const chooseImagePrimaryButton = document.querySelector("#choose-image-primary");
const previewImageButton = document.querySelector("#preview-image");
const changeImageButton = document.querySelector("#change-image");
const uploadDropzone = document.querySelector("#upload-dropzone");
const uploadPreviewState = document.querySelector("#upload-preview-state");
const qrPreview = document.querySelector("#qr-preview");
const qrPreviewLarge = document.querySelector("#qr-preview-large");
const fileSize = document.querySelector("#file-size");
const previewDialog = document.querySelector("#image-preview-dialog");
const closePreviewButton = document.querySelector("#close-image-preview");
const fileName = document.querySelector("#file-name");
const urlForm = document.querySelector("#url-form");
const urlInput = document.querySelector("#url-input");
const messageBox = document.querySelector("#scan-message");
const resultBox = document.querySelector("#live-result");
const aiConsent = document.querySelector("#ai-consent");
const video = document.querySelector("#camera-video");
const cameraPlaceholder = document.querySelector("#camera-placeholder");
const cameraOverlay = document.querySelector("#camera-overlay");
const cameraStatus = document.querySelector("#camera-status");
const cameraStatusText = document.querySelector(".camera-status-text");
const startCameraButton = document.querySelector("#start-camera");
const stopCameraButton = document.querySelector("#stop-camera");
const CAMERA_SCAN_TIMEOUT_MS = 30_000;
const CAMERA_FRAME_INTERVAL_MS = 200;
let cameraStream = null;
let scanInProgress = false;
let busyScanning = false;
let imagePreviewUrl = null;
let selectedImage = null;

const scanTabs = document.querySelectorAll("[data-scan-tab]");
const scanPanels = document.querySelectorAll("[data-scan-panel]");

function activateScanPanel(panelId, updateLocation = true) {
  scanTabs.forEach((tab) => {
    const active = tab.dataset.scanTab === panelId;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
  });
  scanPanels.forEach((panel) => {
    panel.hidden = panel.id !== panelId;
  });
  if (updateLocation) history.replaceState(null, "", `#${panelId}`);
}

scanTabs.forEach((tab, index) => {
  tab.addEventListener("click", () => activateScanPanel(tab.dataset.scanTab));
  tab.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    event.preventDefault();
    const direction = event.key === "ArrowRight" ? 1 : -1;
    const nextTab = scanTabs[(index + direction + scanTabs.length) % scanTabs.length];
    nextTab.focus();
    activateScanPanel(nextTab.dataset.scanTab);
  });
});

if (scanTabs.length) {
  const hashPanel = window.location.hash.slice(1);
  const initialPanel = [...scanPanels].some((panel) => panel.id === hashPanel)
    ? hashPanel
    : "panel-upload";
  activateScanPanel(initialPanel, false);
}

function showMessage(message, type = "error") {
  messageBox.textContent = message;
  messageBox.className = `alert-box alert-${type}`;
  messageBox.hidden = false;
}

function clearMessage() {
  messageBox.hidden = true;
  messageBox.textContent = "";
  resultBox.hidden = true;
  resultBox.replaceChildren();
}

function addElement(parent, tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text) element.textContent = text;
  parent.append(element);
  return element;
}

function showResult(result) {
  resultBox.replaceChildren();
  resultBox.hidden = false;
  const heading = document.createElement("div");
  heading.className = "live-result-heading";
  addElement(heading, "span", "live-result-kicker", "ANALYSIS COMPLETE");
  resultBox.append(heading);

  if (result.status === "not_a_web_url") {
    addElement(heading, "h3", "text-neutral", "QR detected · not a web address");
    addElement(resultBox, "p", "live-result-copy", result.message);
  } else if (result.status === "ai_analyzed") {
    const verdictLabels = {
      phishing: ["Potential phishing", "text-danger"],
      safe: ["No obvious phishing signs", "text-safe"],
      uncertain: ["Could not verify", "text-neutral"],
    };
    const [label, className] = verdictLabels[result.prediction] || verdictLabels.uncertain;
    addElement(heading, "h3", className, label);
    addElement(
      resultBox,
      "p",
      "live-result-copy",
      `${result.report.content_type}: ${result.report.summary}`
    );
    addElement(resultBox, "p", "live-result-copy", result.report.full_report);
    addElement(
      resultBox,
      "p",
      "live-result-copy",
      `AI phishing-risk estimate: ${(result.phishing_probability * 100).toFixed(2)}%. This is an uncalibrated estimate, not verification.`
    );
    for (const [label, items] of [
      ["Risk factors", result.report.risk_factors],
      ["Recommendations", result.report.recommendations],
    ]) {
      if (!items.length) continue;
      addElement(resultBox, "strong", "live-result-copy", label);
      const list = addElement(resultBox, "ul", "live-result-list");
      for (const item of items) addElement(list, "li", "live-result-copy", item);
    }
  } else {
    const isPhishing = result.prediction === "phishing";
    addElement(
      heading,
      "h3",
      isPhishing ? "text-danger" : "text-safe",
      isPhishing ? "Potential phishing" : "Likely safe"
    );
    addElement(resultBox, "p", "live-result-url", result.url);
    addElement(
      resultBox,
      "p",
      "live-result-copy",
      `Phishing probability: ${(result.phishing_probability * 100).toFixed(2)}% · ${result.method}. This score is not a guarantee of safety.`
    );
  }
  if (result.result_url) {
    const link = document.createElement("a");
    link.className = "text-link";
    link.href = result.result_url;
    link.textContent = "Open full report →";
    resultBox.append(link);
  }
}

async function postForm(url, formData) {
  const response = await fetch(url, { method: "POST", body: formData });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "The scan could not be completed.");
  return data;
}

function openImagePicker() {
  imageInput.click();
}

function resetImagePreview() {
  if (imagePreviewUrl) URL.revokeObjectURL(imagePreviewUrl);
  imagePreviewUrl = null;
  selectedImage = null;
  imageInput.value = "";
  uploadPreviewState.hidden = true;
  uploadDropzone.hidden = false;
  previewImageButton.disabled = true;
  fileName.textContent = "Selected image";
  fileSize.textContent = "";
}

function previewSelectedImage(image) {
  if (imagePreviewUrl) URL.revokeObjectURL(imagePreviewUrl);
  selectedImage = image;
  imagePreviewUrl = URL.createObjectURL(image);
  qrPreview.src = imagePreviewUrl;
  qrPreviewLarge.src = imagePreviewUrl;
  fileName.textContent = image.name;
  fileSize.textContent = `${(image.size / 1024).toFixed(0)} KB · ${image.type.replace("image/", "").toUpperCase()}`;
  uploadDropzone.hidden = true;
  uploadPreviewState.hidden = false;
  previewImageButton.disabled = false;
  clearMessage();
}

chooseImageButton.addEventListener("click", openImagePicker);
chooseImagePrimaryButton.addEventListener("click", openImagePicker);
imageInput.addEventListener("change", () => {
  const image = imageInput.files[0];
  if (!image) return;
  const imageExtension = image.name.split(".").pop().toLowerCase();
  if (
    (image.type && !image.type.startsWith("image/")) ||
    (!image.type && !["png", "jpg", "jpeg", "webp"].includes(imageExtension))
  ) {
    resetImagePreview();
    showMessage("Choose a PNG, JPG, JPEG, or WEBP image.");
    return;
  }
  if (image.size > 5 * 1024 * 1024) {
    resetImagePreview();
    showMessage("Image files must be 5 MB or smaller.");
    return;
  }
  previewSelectedImage(image);
});

changeImageButton.addEventListener("click", () => {
  imageInput.value = "";
  openImagePicker();
});

previewImageButton.addEventListener("click", () => {
  if (imagePreviewUrl && !previewDialog.open) previewDialog.showModal();
});

closePreviewButton.addEventListener("click", () => previewDialog.close());
previewDialog.addEventListener("click", (event) => {
  if (event.target === previewDialog) previewDialog.close();
});

uploadForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const image = selectedImage;
  if (!image) {
    imageInput.click();
    return;
  }
  clearMessage();
  if (image.size > 5 * 1024 * 1024) {
    showMessage("Image files must be 5 MB or smaller.");
    return;
  }
  const submitButton = uploadForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  submitButton.innerHTML = "Analyzing image…";
  try {
    const formData = new FormData();
    formData.append("image", image);
    formData.append("ai_consent", String(aiConsent.checked));
    showResult(await postForm("/api/scan-image", formData));
  } catch (error) {
    showMessage(error.message);
  } finally {
    submitButton.disabled = false;
    submitButton.innerHTML = 'Analyze QR image <span>→</span>';
  }
});

uploadDropzone.addEventListener("click", (event) => {
  if (event.target !== imageInput && !event.target.closest("button")) openImagePicker();
});
uploadDropzone.addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    openImagePicker();
  }
});

urlForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  clearMessage();
  const submitButton = urlForm.querySelector('button[type="submit"]');
  submitButton.disabled = true;
  submitButton.textContent = "Analyzing…";
  try {
    const response = await fetch("/api/analyze-url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlInput.value }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "The URL could not be analyzed.");
    showResult(result);
  } catch (error) {
    showMessage(error.message);
  } finally {
    submitButton.disabled = false;
    submitButton.innerHTML = 'Analyze <span>→</span>';
  }
});

function stopCamera() {
  scanInProgress = false;
  if (cameraStream) {
    cameraStream.getTracks().forEach((track) => track.stop());
    cameraStream = null;
  }
  video.pause();
  video.srcObject = null;
  video.hidden = true;
  cameraPlaceholder.hidden = false;
  cameraOverlay.hidden = true;
  cameraStatus.hidden = true;
  startCameraButton.hidden = false;
  stopCameraButton.hidden = true;
}

async function scanFrames() {
  const canvas = document.createElement("canvas");
  const context = canvas.getContext("2d");
  const startedAt = Date.now();
  while (scanInProgress && cameraStream) {
    const elapsed = Date.now() - startedAt;
    if (elapsed >= CAMERA_SCAN_TIMEOUT_MS) {
      stopCamera();
      showMessage("No readable QR code found in 30 seconds. Move the code closer, improve the lighting, and try again.");
      return;
    }

    if (video.readyState >= HTMLMediaElement.HAVE_CURRENT_DATA && !busyScanning) {
      busyScanning = true;
      try {
        const scale = Math.min(1, 640 / video.videoWidth, 480 / video.videoHeight);
        canvas.width = Math.max(1, Math.round(video.videoWidth * scale));
        canvas.height = Math.max(1, Math.round(video.videoHeight * scale));
        context.drawImage(video, 0, 0, canvas.width, canvas.height);
        const frame = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", 0.85));
        if (!frame) throw new Error("Could not capture a camera frame.");
        const formData = new FormData();
        formData.append("image", frame, "camera-frame.jpg");
        formData.append("ai_consent", String(aiConsent.checked));
        const result = await postForm("/api/scan-frame", formData);
        if (!scanInProgress) return;
        if (result.status !== "not_found") {
          stopCamera();
          showResult(result);
          return;
        }
      } catch (error) {
        if (!scanInProgress) return;
        stopCamera();
        showMessage(error.message);
        return;
      } finally {
        busyScanning = false;
      }
    }
    const secondsLeft = Math.ceil((CAMERA_SCAN_TIMEOUT_MS - (Date.now() - startedAt)) / 1000);
    cameraStatusText.textContent = `Looking for a QR code · ${secondsLeft}s left`;
    await new Promise((resolve) => window.setTimeout(resolve, CAMERA_FRAME_INTERVAL_MS));
  }
}

startCameraButton.addEventListener("click", async () => {
  clearMessage();
  if (!navigator.mediaDevices?.getUserMedia) {
    showMessage("Camera access is unavailable. Use localhost or a secure HTTPS page in a supported browser.");
    return;
  }
  startCameraButton.disabled = true;
  try {
    cameraStream = await navigator.mediaDevices.getUserMedia({
      video: {
        facingMode: { ideal: "environment" },
        width: { ideal: 640 },
        height: { ideal: 480 },
      },
      audio: false,
    });
    video.srcObject = cameraStream;
    await video.play();
    if (!video.videoWidth) {
      await new Promise((resolve) => video.addEventListener("loadedmetadata", resolve, { once: true }));
    }
    cameraPlaceholder.hidden = true;
    video.hidden = false;
    cameraOverlay.hidden = false;
    cameraStatus.hidden = false;
    cameraStatusText.textContent = "Looking for a QR code · 30s left";
    startCameraButton.hidden = true;
    stopCameraButton.hidden = false;
    scanInProgress = true;
    scanFrames();
  } catch (error) {
    stopCamera();
    const cameraErrors = {
      NotAllowedError: "Camera permission was denied. Allow camera access for this site in your browser settings, then try again.",
      NotFoundError: "No camera was found. Connect a camera or use image upload instead.",
      NotReadableError: "The camera is busy in another app. Close other camera apps and try again.",
      OverconstrainedError: "The camera does not support the requested settings. Try another camera or use image upload.",
      SecurityError: "The browser blocked camera access. Open this app on localhost or HTTPS and allow camera permission.",
    };
    showMessage(cameraErrors[error.name] || `Could not start the camera: ${error.message}`);
  } finally {
    startCameraButton.disabled = false;
  }
});

stopCameraButton.addEventListener("click", stopCamera);
window.addEventListener("pagehide", stopCamera);

for (const eventName of ["dragenter", "dragover"]) {
  uploadDropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    uploadDropzone.classList.add("drag-over");
  });
}
for (const eventName of ["dragleave", "drop"]) {
  uploadDropzone.addEventListener(eventName, (event) => {
    event.preventDefault();
    uploadDropzone.classList.remove("drag-over");
  });
}
uploadDropzone.addEventListener("drop", (event) => {
  if (event.dataTransfer.files.length) {
    imageInput.files = event.dataTransfer.files;
    imageInput.dispatchEvent(new Event("change", { bubbles: true }));
  }
});

window.addEventListener("pagehide", () => {
  if (imagePreviewUrl) URL.revokeObjectURL(imagePreviewUrl);
});
