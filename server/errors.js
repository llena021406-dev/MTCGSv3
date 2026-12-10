// Errors that carry the HTTP status the server should answer with.

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export class ValidationError extends HttpError {
  constructor(message) {
    super(400, message);
  }
}

export class NotConfiguredError extends HttpError {
  constructor(message) {
    super(503, message);
  }
}

export class PaymongoError extends HttpError {
  constructor(message, paymongoStatus) {
    super(502, message);
    this.paymongoStatus = paymongoStatus;
  }
}
