import { NextFunction, Request, Response } from 'express'
import { ActivepiecesError, ErrorCode, Principal } from '@activepieces/shared'
import { FastifyBaseLogger } from 'fastify'
import { system } from '../helper/system/system'
import { accessTokenManager } from './lib/access-token-manager'
import { supabaseAuthMiddleware } from './supabase-auth-middleware'

interface AuthenticatedRequest extends Request {
  user?: Principal
}

// Feature flag to switch between JWT and Supabase auth
const USE_SUPABASE_AUTH = system.get('USE_SUPABASE_AUTH') === 'true'

export const hybridAuthMiddleware = (log: FastifyBaseLogger) => {
  const supabaseMiddleware = supabaseAuthMiddleware(log)

  return {
    async authenticate(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
      try {
        const token = extractBearerToken(req)
        
        if (!token) {
          res.status(401).json({ 
            error: 'No token provided',
            code: ErrorCode.INVALID_BEARER_TOKEN 
          })
          return
        }

        // Try to determine token type
        const tokenType = await determineTokenType(token, log)

        if (USE_SUPABASE_AUTH && tokenType === 'supabase') {
          // Use Supabase auth middleware
          await supabaseMiddleware.authenticate(req, res, next)
          return
        } else if (tokenType === 'jwt') {
          // Use existing JWT auth
          await authenticateWithJWT(req, res, next, token, log)
          return
        } else {
          // If we can't determine the token type or it's invalid
          res.status(401).json({
            error: 'Invalid token format',
            code: ErrorCode.INVALID_BEARER_TOKEN
          })
          return
        }
      } catch (error) {
        log.error('Hybrid authentication middleware error:', error)
        
        if (error instanceof ActivepiecesError) {
          const statusCode = getStatusCodeForError(error.code)
          res.status(statusCode).json({
            error: error.params.message,
            code: error.code
          })
          return
        }

        res.status(401).json({
          error: 'Authentication failed',
          code: ErrorCode.AUTHENTICATION
        })
      }
    }
  }
}

async function determineTokenType(token: string, log: FastifyBaseLogger): Promise<'jwt' | 'supabase' | 'unknown'> {
  try {
    // First, try to decode as JWT to see if it has the right structure
    const parts = token.split('.')
    if (parts.length === 3) {
      try {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64').toString())
        
        // Check if it's an Activepieces JWT (has our specific fields)
        if (payload.type && payload.platform && payload.tokenVersion !== undefined) {
          return 'jwt'
        }
        
        // Check if it's a Supabase JWT (has aud, sub, iss typical of Supabase)
        if (payload.aud && payload.sub && payload.iss && payload.iss.includes('supabase')) {
          return 'supabase'
        }
      } catch (e) {
        // Not a valid JWT
      }
    }
    
    // If it's not a JWT format, it might be a Supabase session token
    // Supabase tokens are typically longer and don't follow JWT format
    if (token.length > 40 && !token.includes('.')) {
      return 'supabase'
    }
    
    return 'unknown'
  } catch (error) {
    log.error('Error determining token type:', error)
    return 'unknown'
  }
}

async function authenticateWithJWT(
  req: AuthenticatedRequest, 
  res: Response, 
  next: NextFunction, 
  token: string, 
  log: FastifyBaseLogger
): Promise<void> {
  try {
    const principal = await accessTokenManager.verifyPrincipal(token)
    req.user = principal
    next()
  } catch (error) {
    log.error('JWT authentication error:', error)
    
    if (error instanceof ActivepiecesError) {
      const statusCode = getStatusCodeForError(error.code)
      res.status(statusCode).json({
        error: error.params.message,
        code: error.code
      })
      return
    }

    res.status(401).json({
      error: 'JWT authentication failed',
      code: ErrorCode.INVALID_BEARER_TOKEN
    })
  }
}

function extractBearerToken(req: Request): string | null {
  const authHeader = req.headers.authorization
  if (!authHeader) {
    return null
  }

  const parts = authHeader.split(' ')
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return null
  }

  return parts[1]
}

function getStatusCodeForError(errorCode: ErrorCode): number {
  switch (errorCode) {
    case ErrorCode.INVALID_BEARER_TOKEN:
    case ErrorCode.SESSION_EXPIRED:
    case ErrorCode.AUTHENTICATION:
      return 401
    case ErrorCode.AUTHORIZATION:
      return 403
    default:
      return 500
  }
}

// Export types for use in other files
export type { AuthenticatedRequest }