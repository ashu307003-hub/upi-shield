# UPI Shield Link Protection

This unpacked Chrome/Edge extension checks clicked external web links using a
trusted UPI Shield API. It requires an active dashboard session and an API
allowlist entry for the extension ID.

## Install for testing

1. Extract the ZIP to a folder on your computer.
2. Open `chrome://extensions` in Chrome or `edge://extensions` in Edge.
3. Turn on **Developer mode**, choose **Load unpacked**, and select the extracted
   `extension` folder.
4. Copy the extension ID shown by the browser.
5. In the API service environment, set
   `BROWSER_EXTENSION_ORIGINS=chrome-extension://<extension-id>` and redeploy.
   For multiple browsers, separate each extension origin with a comma.
6. Open the extension popup, enter the trusted API origin
   `https://upi-shield-api-egbl.onrender.com`, and sign in to the dashboard
   connected to that same API.

The extension checks clicked external anchor links. It does not check direct
navigation, links opened by mobile apps, page contents, QR codes, or payments.
This project does not currently have a Chrome Web Store listing.
