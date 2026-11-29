const apiOriginInput = document.getElementById("api-origin");
const statusMessage = document.getElementById("status");

function showStatus(message, isError = false) {
  statusMessage.textContent = message;
  statusMessage.dataset.error = String(isError);
}

readApiOrigin()
  .then((apiOrigin) => {
    apiOriginInput.value = apiOrigin;
  })
  .catch((error) => {
    showStatus(error.message || "Could not load the saved API address.", true);
  });

document.getElementById("api-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  showStatus("");

  try {
    const apiOrigin = normalizeApiOrigin(apiOriginInput.value);
    await chrome.storage.local.set({ [API_ORIGIN_STORAGE_KEY]: apiOrigin });
    apiOriginInput.value = apiOrigin;
    showStatus("API address saved. Sign in to the dashboard using this backend.");
  } catch (error) {
    showStatus(error.message || "Could not save the API address.", true);
  }
});
