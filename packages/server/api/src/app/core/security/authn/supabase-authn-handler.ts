import { ActivepiecesError, ErrorCode, isNil, Principal, PrincipalType } from '@activepieces/shared'
import { FastifyRequest } from 'fastify'
import { system } from '../../../helper/system/system'
import { userService } from '../../../user/user-service'
import { supabaseAuthService } from '../../../authentication/supabase-auth.service'
import { BaseSecurityHandler } from '../security-handler'

export class SupabaseAuthnHandler extends BaseSecurityHandler {
    private static readonly HEADER_NAME = 'authorization'
    private static readonly HEADER_PREFIX = 'Bearer '

    protected async canHandle(request: FastifyRequest): Promise<boolean> {
        // Only handle requests if Supabase auth is enabled
        const useSupabaseAuth = system.get('USE_SUPABASE_AUTH') === 'true'
        if (!useSupabaseAuth) {
            return false
        }

        const header = request.headers[SupabaseAuthnHandler.HEADER_NAME]
        const prefix = SupabaseAuthnHandler.HEADER_PREFIX
        const routeMatches = header?.startsWith(prefix) ?? false
        const skipAuth = request.routeOptions.config?.skipAuth ?? false
        
        if (!routeMatches || skipAuth) {
            return false
        }

        // Try to determine if this is a Supabase token
        const token = this.extractToken(request)
        if (!token) {
            return false
        }

        return await this.isSupabaseToken(token)
    }

    protected async doHandle(request: FastifyRequest): Promise<void> {
        const token = this.extractTokenOrThrow(request)
        const authService = supabaseAuthService(request.log)
        
        try {
            // Verify token with Supabase
            const supabaseUser = await authService.verifyToken(token)
            
            // Get user context from Supabase
            const context = await authService.getUserContext(supabaseUser.id)
            
            if (!context) {
                throw new ActivepiecesError({
                    code: ErrorCode.AUTHENTICATION,
                    params: {
                        message: 'No user context found'
                    }
                })
            }

            // Find corresponding Activepieces user
            const user = await userService.getBySupabaseId({
                supabaseUserId: supabaseUser.id,
                platformId: context.current_platform_id!
            })
            
            if (!user) {
                throw new ActivepiecesError({
                    code: ErrorCode.AUTHORIZATION,
                    params: {
                        message: 'User not found in platform'
                    }
                })
            }

            // Create principal object for compatibility with existing code
            const principal: Principal & { supabaseUserId: string } = {
                id: user.id,
                type: PrincipalType.USER,
                projectId: context.current_project_id || '',
                platform: {
                    id: context.current_platform_id!
                },
                tokenVersion: 1, // Supabase doesn't use token versioning
                supabaseUserId: supabaseUser.id
            }

            request.principal = principal
        } catch (error) {
            request.log.error('Supabase authentication error:', error)
            
            if (error instanceof ActivepiecesError) {
                throw error
            }

            throw new ActivepiecesError({
                code: ErrorCode.AUTHENTICATION,
                params: {
                    message: 'Supabase authentication failed'
                }
            })
        }
    }

    private extractToken(request: FastifyRequest): string | null {
        const header = request.headers[SupabaseAuthnHandler.HEADER_NAME]
        const prefix = SupabaseAuthnHandler.HEADER_PREFIX
        return header?.substring(prefix.length) || null
    }

    private extractTokenOrThrow(request: FastifyRequest): string {
        const token = this.extractToken(request)

        if (isNil(token)) {
            throw new ActivepiecesError({
                code: ErrorCode.AUTHENTICATION,
                params: {
                    message: 'missing access token',
                },
            })
        }

        return token
    }

    private async isSupabaseToken(token: string): Promise<boolean> {
        try {
            // Try to determine if this is a Supabase token by its structure
            const parts = token.split('.')
            
            if (parts.length === 3) {
                // It's a JWT - check if it's from Supabase
                try {
                    const payload = JSON.parse(Buffer.from(parts[1], 'base64').toString())
                    
                    // Check if it's a Supabase JWT (has aud, sub, iss typical of Supabase)
                    if (payload.aud && payload.sub && payload.iss && payload.iss.includes('supabase')) {
                        return true
                    }
                } catch (e) {
                    // Not a valid JWT payload
                }
            }
            
            // If it's not a JWT format, it might be a Supabase session token
            // Supabase session tokens are typically longer and don't follow JWT format
            if (token.length > 40 && !token.includes('.')) {
                return true
            }
            
            return false
        } catch (error) {
            return false
        }
    }
}