# Short project demo video

This is a recording guide for a 2–3 minute project walkthrough. Record your own screen in VS Code and your browser; the project does not include a prerecorded video.

## Before recording

1. Open the `QR_Phishing_Detection_System` folder in VS Code.
2. Activate `.venv`, run `python run.py`, and open `http://127.0.0.1:5000`.
3. Prepare one QR image that contains a web address and one example URL. Do not use a real suspicious URL that you might accidentally open.
4. If demonstrating the webcam, allow browser camera permission and show a QR code on a second screen or printed paper. Keep the URL unopened.

## Suggested recording and narration

1. **Introduction (15 seconds):** “This is QR Sentinel, a local QR-code phishing detection web app built with Flask, OpenCV, SQLite, and my trained TF-IDF Logistic Regression model.”
2. **Overview (15 seconds):** Show the home page and point out the three options: upload an image, scan live, and analyze a URL.
3. **Image upload (25 seconds):** Open Scanner, choose the prepared QR image, and show the extracted URL, model classification, and phishing probability. Mention that the destination was not visited.
4. **Live camera (25 seconds):** Start the webcam, hold up a QR code, wait for the scan, then show the result. Stop or let the app stop the camera after recognition.
5. **URL check (20 seconds):** Paste an example HTTP/HTTPS URL or bare domain and show the analysis. Explain that this evaluates URL text, not the website.
6. **History and implementation (25 seconds):** Open Scan history, then briefly show `backend/app.py`, `backend/predictor.py`, and the `models` folder in VS Code.
7. **Limitations (10 seconds):** Close with: “A likely-safe result is not a guarantee. The model does not inspect page content or redirects, and scanned links are never opened.”

## Recording reminders

- Keep browser address bar on the local `127.0.0.1` address.
- Do not show personal files, credentials, or private browser tabs.
- Avoid clicking or navigating to a URL produced by a QR code.
- If camera permission is denied, use the image upload demo instead.
