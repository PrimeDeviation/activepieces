import { NextFunction, Request, Response } from 'express'
import { ActivepiecesError, ErrorCode, Principal, PrincipalType } from '@activepieces/shared'
import { FastifyBaseLogger } from 'fastify'
import { system } from '../helper/system/system'
import { userService } from '../user/user-service'
import { supabaseAuthService } from './supabase-auth.service'

interface AuthenticatedRequest extends Request {
  user?: Principal
}

export const supabaseAuthMiddleware = (log: FastifyBaseLogger) => {
  const authService = supabaseAuthService(log)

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

        // Verify token with Supabase
        const supabaseUser = await authService.verifyToken(token)
        
        // Get user context from Supabase
        const context = await authService.getUserContext(supabaseUser.id)
        
        if (!context) {
          res.status(401).json({ 
            error: 'No user context found',
            code: ErrorCode.AUTHENTICATION 
          })
          return
        }

        // Find corresponding Activepieces user
        const user = await findActivepiecesUser(supabaseUser.id, context.current_platform_id)
        
        if (!user) {
          res.status(401).json({ 
            error: 'User not found in platform',
            code: ErrorCode.AUTHORIZATION 
          })
          return
        }

        // Create principal object for compatibility with existing code
        const principal: Principal = {
          id: user.id,
          type: PrincipalType.USER,
          projectId: context.current_project_id || '',
          platform: {
            id: context.current_platform_id!
          },
          tokenVersion: 1, // Supabase doesn't use token versioning
          supabaseUserId: supabaseUser.id // Add this for reference
        } as Principal & { supabaseUserId: string }

        // Add principal to request object
        req.user = principal
        
        next()
      } catch (error) {
        log.error('Authentication middleware error:', error)
        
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

async function findActivepiecesUser(supabaseUserId: string, platformId?: string) {
  try {
    // First try to find user by externalId (if we're storing Supabase ID there)
    if (platformId) {
      const userByExternalId = await userService.getByPlatformAndExternalId({
        platformId,
        externalId: supabaseUserId
      })
      
      if (userByExternalId) {
        return userByExternalId
      }
    }

    // If not found, we might need to look up via user_profiles table in Supabase
    // This would require a direct query to get the mapping
    // For now, return null and let the authentication fail
    // TODO: Implement proper user mapping lookup
    
    return null
  } catch (error) {
    system.globalLogger().error('Error finding Activepieces user:', error)
    return null
  }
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