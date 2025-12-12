# jwt-simple-utils

Small wrapper around `jsonwebtoken` to simplify creating and verifying JWT tokens.

**Features**
- `signToken(payload, options)` — create JWT
- `verifyToken(token, options)` — verify JWT and get decoded payload
- `decodeToken(token, options)` — decode without verifying

## Install

```bash
npm install jwt-simple-utils
