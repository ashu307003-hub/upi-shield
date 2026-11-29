type EndpointResult = {
  url: string;
  error: string | null;
};

function parseEndpoint(value: string | undefined, variable: string): EndpointResult {
  if (!value?.trim()) {
    return { url: "", error: `${variable} is required.` };
  }

  let endpoint: URL;
  try {
    endpoint = new URL(value.trim());
  } catch {
    return { url: "", error: `${variable} must be a valid HTTP(S) origin.` };
  }

  if (
    !["http:", "https:"].includes(endpoint.protocol) ||
    !endpoint.hostname ||
    endpoint.username ||
    endpoint.password ||
    endpoint.pathname !== "/" ||
    endpoint.search ||
    endpoint.hash
  ) {
    return { url: "", error: `${variable} must be an HTTP(S) origin without a path.` };
  }

  return { url: endpoint.origin, error: null };
}

export function resolveMobileEndpoints(
  apiValue: string | undefined,
  webValue: string | undefined,
) {
  const api = parseEndpoint(apiValue, "EXPO_PUBLIC_API_URL");
  const web = parseEndpoint(webValue, "EXPO_PUBLIC_WEB_URL");
  const errors = [api.error, web.error].filter(
    (error): error is string => error !== null,
  );

  return {
    apiUrl: api.url,
    webUrl: web.url,
    configurationError: errors.length
      ? `${errors.join(" ")} Set both values in the build environment before using the app.`
      : null,
  };
}
