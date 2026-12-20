export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export const badRequest = (message: string, code = "BAD_REQUEST") =>
  new ApiError(400, code, message);
export const unauthorized = (message = "authentication required", code = "UNAUTHORIZED") =>
  new ApiError(401, code, message);
export const forbidden = (message = "forbidden", code = "FORBIDDEN") =>
  new ApiError(403, code, message);
export const notFound = (message = "not found", code = "NOT_FOUND") =>
  new ApiError(404, code, message);
export const conflict = (message: string, code = "CONFLICT") =>
  new ApiError(409, code, message);
export const payloadTooLarge = (message = "payload too large", code = "PAYLOAD_TOO_LARGE") =>
  new ApiError(413, code, message);
export const unsupportedMediaType = (message = "unsupported content type") =>
  new ApiError(415, "UNSUPPORTED_MEDIA_TYPE", message);
export const tooManyRequests = (message = "too many requests") =>
  new ApiError(429, "RATE_LIMITED", message);
export const serviceUnavailable = (message = "service unavailable") =>
  new ApiError(503, "SERVICE_UNAVAILABLE", message);
