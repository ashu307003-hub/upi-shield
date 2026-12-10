import { useState } from "react";
import { apiUrl } from "../lib/api/client";

type ScreenshotPreviewProps = {
  path: string;
  alt: string;
};

export function ScreenshotPreview({ path, alt }: ScreenshotPreviewProps) {
  const [unavailable, setUnavailable] = useState(false);

  if (unavailable) {
    return (
      <div className="screenshot-preview-unavailable" role="status">
        Screenshot unavailable
      </div>
    );
  }

  return (
    <img
      src={apiUrl(path)}
      crossOrigin="use-credentials"
      alt={alt}
      loading="lazy"
      onError={() => setUnavailable(true)}
    />
  );
}
