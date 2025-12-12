const jwt = require("jsonwebtoken");

function _getSecret(options) {
  // options.secret override > process.env.JWT_SECRET
  return (options && options.secret) || process.env.JWT_SECRET || null;
}

/**
 * Sign a token
 * @param {Object} payload - payload to sign (object)
 * @param {Object} [options] - { secret, expiresIn, issuer, audience, algorithm }
 * @returns {String} JWT token
 */
function signToken(payload = {}, options = {}) {
  const secret = _getSecret(options);
  if (!secret) {
    throw new Error("JWT secret not provided. Set process.env.JWT_SECRET or pass options.secret");
  }

  const signOptions = {};
  if (options.expiresIn) signOptions.expiresIn = options.expiresIn;
  if (options.issuer) signOptions.issuer = options.issuer;
  if (options.audience) signOptions.audience = options.audience;
  if (options.algorithm) signOptions.algorithm = options.algorithm;

  return jwt.sign(payload, secret, signOptions);
}

/**
 * Verify a token
 * @param {String} token - JWT token
 * @param {Object} [options] - { secret, issuer, audience, algorithms }
 * @returns {Object} decoded payload
 * @throws {Error} jwt.TokenExpiredError | jwt.JsonWebTokenError | Error
 */
function verifyToken(token, options = {}) {
  const secret = _getSecret(options);
  if (!secret) {
    throw new Error("JWT secret not provided. Set process.env.JWT_SECRET or pass options.secret");
  }

  const verifyOptions = {};
  if (options.issuer) verifyOptions.issuer = options.issuer;
  if (options.audience) verifyOptions.audience = options.audience;
  if (options.algorithms) verifyOptions.algorithms = options.algorithms;

  return jwt.verify(token, secret, verifyOptions);
}

/**
 * Decode token without verifying signature.
 * @param {String} token
 * @param {Object} [options] - { complete: boolean } => if complete true returns { header, payload, signature }
 * @returns {Object|null}
 */
function decodeToken(token, options = {}) {
  return jwt.decode(token, { complete: !!options.complete });
}

module.exports = {
  signToken,
  verifyToken,
  decodeToken,
};
