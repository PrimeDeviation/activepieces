import { createClient, SupabaseClient } from '@supabase/supabase-js'
import { ActivepiecesError, AuthenticationResponse, ErrorCode, PlatformRole, User, UserIdentity, UserIdentityProvider } from '@activepieces/shared'
import { FastifyBaseLogger } from 'fastify'
import { system } from '../helper/system/system'
import { userService } from '../user/user-service'
import { supabaseAuthUtils } from './supabase-auth-utils'

// Use localhost Supabase by default for development
const SUPABASE_URL = system.get('SUPABASE_URL') || 'http://127.0.0.1:54321'
const SUPABASE_SERVICE_ROLE_KEY = system.get('SUPABASE_SERVICE_ROLE_KEY') || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU'

interface SupabaseUser {
  id: string
  email: string
  email_confirmed_at?: string
  user_metadata?: {
    first_name?: string
    last_name?: string
    provider?: string
  }
  app_metadata?: {
    provider?: string
  }
}

interface UserContext {
  user_id: string
  current_platform_id?: string
  current_project_id?: string
  platform_role?: string
  project_role?: string
}

export const supabaseAuthService = (log: FastifyBaseLogger) => {
  const supabase: SupabaseClient = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  })

  return {
    async signUp(params: SignUpParams): Promise<AuthenticationResponse> {
      try {
        const { data, error } = await supabase.auth.admin.createUser({
          email: params.email,
          password: params.password,
          email_confirm: params.provider !== UserIdentityProvider.EMAIL, // Auto-confirm for OAuth providers
          user_metadata: {
            first_name: params.firstName,
            last_name: params.lastName,
            provider: params.provider
          }
        })

        if (error || !data.user) {
          throw new ActivepiecesError({
            code: ErrorCode.AUTHENTICATION,
            params: {
              message: error?.message || 'Failed to create user'
            }
          })
        }

        // Create Activepieces user record
        let activepiecesUser
        if (params.platformId) {
          // Create user as member of existing platform
          await this.createPlatformMembership(data.user.id, params.platformId, PlatformRole.MEMBER)
          activepiecesUser = await userService.createWithSupabaseId({
            supabaseUserId: data.user.id,
            platformId: params.platformId,
            platformRole: PlatformRole.MEMBER
          })
        } else {
          // Create personal platform for new users
          const personalPlatformId = await this.createPersonalPlatform(data.user)
          activepiecesUser = await userService.createWithSupabaseId({
            supabaseUserId: data.user.id,
            platformId: personalPlatformId,
            platformRole: PlatformRole.OWNER
          })
        }

        // Get user context and generate response
        return await this.getUserAuthResponse(data.user.id, params.platformId || activepiecesUser.platformId)
      } catch (error) {
        log.error('Supabase signup error:', error)
        throw error instanceof ActivepiecesError ? error : new ActivepiecesError({
          code: ErrorCode.AUTHENTICATION,
          params: {
            message: 'Failed to sign up user'
          }
        })
      }
    },

    async signInWithPassword(params: SignInParams): Promise<AuthenticationResponse> {
      try {
        const { data, error } = await supabase.auth.signInWithPassword({
          email: params.email,
          password: params.password
        })

        if (error || !data.user) {
          if (error?.message?.includes('Invalid login credentials')) {
            throw new ActivepiecesError({
              code: ErrorCode.INVALID_CREDENTIALS,
              params: {
                message: 'Invalid email or password'
              }
            })
          }
          throw new ActivepiecesError({
            code: ErrorCode.AUTHENTICATION,
            params: {
              message: error?.message || 'Failed to sign in'
            }
          })
        }

        // Check if user's email is verified
        if (!data.user.email_confirmed_at) {
          throw new ActivepiecesError({
            code: ErrorCode.EMAIL_IS_NOT_VERIFIED,
            params: {
              message: 'Email not verified'
            }
          })
        }

        // Get platform ID for user
        const platformId = params.predefinedPlatformId || await this.getPersonalPlatformId(data.user.id)
        
        if (!platformId) {
          throw new ActivepiecesError({
            code: ErrorCode.AUTHENTICATION,
            params: {
              message: 'No platform found for user'
            }
          })
        }

        return await this.getUserAuthResponse(data.user.id, platformId)
      } catch (error) {
        log.error('Supabase signin error:', error)
        throw error instanceof ActivepiecesError ? error : new ActivepiecesError({
          code: ErrorCode.AUTHENTICATION,
          params: {
            message: 'Failed to sign in'
          }
        })
      }
    },

    async verifyToken(token: string): Promise<SupabaseUser> {
      try {
        const { data, error } = await supabase.auth.getUser(token)
        
        if (error || !data.user) {
          throw new ActivepiecesError({
            code: ErrorCode.INVALID_BEARER_TOKEN,
            params: {
              message: 'Invalid access token'
            }
          })
        }

        return {
          id: data.user.id,
          email: data.user.email!,
          email_confirmed_at: data.user.email_confirmed_at,
          user_metadata: data.user.user_metadata,
          app_metadata: data.user.app_metadata
        }
      } catch (error) {
        log.error('Token verification error:', error)
        throw error instanceof ActivepiecesError ? error : new ActivepiecesError({
          code: ErrorCode.INVALID_BEARER_TOKEN,
          params: {
            message: 'Token verification failed'
          }
        })
      }
    },

    async getUserContext(userId: string): Promise<UserContext | null> {
      try {
        const { data, error } = await supabase.rpc('get_user_context', { user_uuid: userId })
        
        if (error) {
          log.error('Failed to get user context:', error)
          return null
        }

        return data?.[0] || null
      } catch (error) {
        log.error('Get user context error:', error)
        return null
      }
    },

    async switchPlatformContext(userId: string, platformId: string): Promise<boolean> {
      try {
        const { data, error } = await supabase.rpc('switch_platform_context', { 
          platform_uuid: platformId 
        })
        
        if (error) {
          log.error('Failed to switch platform context:', error)
          return false
        }

        return data === true
      } catch (error) {
        log.error('Switch platform context error:', error)
        return false
      }
    },

    async switchProjectContext(userId: string, projectId: string): Promise<boolean> {
      try {
        const { data, error } = await supabase.rpc('switch_project_context', { 
          project_uuid: projectId 
        })
        
        if (error) {
          log.error('Failed to switch project context:', error)
          return false
        }

        return data === true
      } catch (error) {
        log.error('Switch project context error:', error)
        return false
      }
    },

    async createPlatformMembership(userId: string, platformId: string, role: PlatformRole): Promise<void> {
      const { error } = await supabase
        .from('platform_users')
        .insert({
          user_id: userId,
          platform_id: platformId,
          role: role,
          status: 'ACTIVE'
        })

      if (error) {
        throw new ActivepiecesError({
          code: ErrorCode.AUTHENTICATION,
          params: {
            message: `Failed to create platform membership: ${error.message}`
          }
        })
      }
    },

    async createPersonalPlatform(user: SupabaseUser): Promise<string> {
      const firstName = user.user_metadata?.first_name || 'User'
      
      // Create platform
      const { data: platformData, error: platformError } = await supabase
        .from('platforms')
        .insert({
          name: `${firstName}'s Platform`,
          slug: `${firstName.toLowerCase()}-platform-${Date.now()}`,
          owner_id: user.id,
          settings: {}
        })
        .select()
        .single()

      if (platformError || !platformData) {
        throw new ActivepiecesError({
          code: ErrorCode.AUTHENTICATION,
          params: {
            message: `Failed to create platform: ${platformError?.message}`
          }
        })
      }

      // Create platform membership
      await this.createPlatformMembership(user.id, platformData.id, PlatformRole.OWNER)

      // Create default project
      const { error: projectError } = await supabase
        .from('projects')
        .insert({
          platform_id: platformData.id,
          name: `${firstName}'s Project`,
          slug: `${firstName.toLowerCase()}-project`,
          owner_id: user.id,
          settings: {}
        })

      if (projectError) {
        throw new ActivepiecesError({
          code: ErrorCode.AUTHENTICATION,
          params: {
            message: `Failed to create project: ${projectError.message}`
          }
        })
      }

      return platformData.id
    },

    async getPersonalPlatformId(userId: string): Promise<string | null> {
      const { data, error } = await supabase
        .from('platform_users')
        .select('platform_id')
        .eq('user_id', userId)
        .eq('status', 'ACTIVE')
        .limit(1)
        .single()

      if (error || !data) {
        return null
      }

      return data.platform_id
    },

    async getUserAuthResponse(userId: string, platformId: string | null): Promise<AuthenticationResponse> {
      // Get user context
      const context = await this.getUserContext(userId)
      
      // Find matching user in Activepieces system
      const user = await supabaseAuthUtils.findActivepiecesUserBySupabaseId(userId, platformId || context?.current_platform_id || '')
      
      if (!user) {
        throw new ActivepiecesError({
          code: ErrorCode.AUTHENTICATION,
          params: {
            message: 'User not found in Activepieces system'
          }
        })
      }

      return supabaseAuthUtils.getProjectAndTokenForSupabase({
        userId: user.id,
        platformId: platformId || context?.current_platform_id || '',
        projectId: context?.current_project_id || null,
        supabaseUserId: userId
      })
    }
  }
}

type SignUpParams = {
  email: string
  firstName: string
  lastName: string
  password: string
  platformId: string | null
  trackEvents: boolean
  newsLetter: boolean
  provider: UserIdentityProvider
}

type SignInParams = {
  email: string
  password: string
  predefinedPlatformId: string | null
}