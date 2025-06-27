import { ActivepiecesError, AuthenticationResponse, ErrorCode, isNil, Principal, PrincipalType, Project, User, UserStatus } from '@activepieces/shared'
import { createClient } from '@supabase/supabase-js'
import { FastifyBaseLogger } from 'fastify'
import { system } from '../helper/system/system'
import { projectService } from '../project/project-service'
import { userService } from '../user/user-service'

// Use localhost Supabase by default for development
const SUPABASE_URL = system.get('SUPABASE_URL') || 'http://127.0.0.1:54321'
const SUPABASE_SERVICE_ROLE_KEY = system.get('SUPABASE_SERVICE_ROLE_KEY') || 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZS1kZW1vIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTk4MzgxMjk5Nn0.EGIM96RAZx35lJzdJsyH-qQwv8Hdp7fsn3W0YpN81IU'

const supabase = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: {
    autoRefreshToken: false,
    persistSession: false
  }
})

export const supabaseAuthUtils = {
  async getProjectAndTokenForSupabase(params: GetProjectAndTokenParams): Promise<AuthenticationResponse> {
    // Get user from Activepieces system
    const user = await userService.getOneOrFail({ id: params.userId })
    
    // Get projects for user
    const projects = await projectService.getAllForUser({
      platformId: params.platformId,
      userId: params.userId,
    })
    
    const project = isNil(params.projectId) ? projects?.[0] : projects.find((project) => project.id === params.projectId)
    
    if (isNil(project)) {
      throw new ActivepiecesError({
        code: ErrorCode.INVITATION_ONLY_SIGN_UP,
        params: {
          message: 'No project found for user',
        },
      })
    }

    // Get user profile from Supabase
    const userProfile = await this.getUserProfile(params.supabaseUserId!)
    
    if (!userProfile) {
      throw new ActivepiecesError({
        code: ErrorCode.EMAIL_IS_NOT_VERIFIED,
        params: {
          email: 'Unknown email',
        },
      })
    }

    if (user.status === UserStatus.INACTIVE) {
      throw new ActivepiecesError({
        code: ErrorCode.USER_IS_INACTIVE,
        params: {
          email: userProfile.email || 'Unknown email',
        },
      })
    }

    // Generate a Supabase access token for this user
    const { data, error } = await supabase.auth.admin.generateAccessToken(params.supabaseUserId!)
    
    if (error || !data.access_token) {
      throw new ActivepiecesError({
        code: ErrorCode.AUTHENTICATION,
        params: {
          message: 'Failed to generate access token',
        },
      })
    }

    return {
      id: user.id,
      platformId: user.platformId,
      platformRole: user.platformRole,
      status: user.status,
      externalId: user.externalId,
      created: user.created,
      updated: user.updated,
      firstName: userProfile.first_name || '',
      lastName: userProfile.last_name || '',
      email: userProfile.email || '',
      trackEvents: true, // Default for Supabase users
      newsLetter: false, // Default for Supabase users
      verified: true, // Supabase handles verification
      token: data.access_token,
      projectId: project.id,
    }
  },

  async getUserProfile(supabaseUserId: string) {
    try {
      const { data, error } = await supabase
        .from('user_profiles')
        .select('*')
        .eq('id', supabaseUserId)
        .single()

      if (error) {
        system.globalLogger().error('Failed to get user profile:', error)
        return null
      }

      // Also get email from auth.users
      const { data: authUser, error: authError } = await supabase.auth.admin.getUserById(supabaseUserId)
      
      if (authError || !authUser.user) {
        system.globalLogger().error('Failed to get auth user:', authError)
        return null
      }

      return {
        ...data,
        email: authUser.user.email
      }
    } catch (error) {
      system.globalLogger().error('Error getting user profile:', error)
      return null
    }
  },

  async createSupabaseUserMapping(supabaseUserId: string, activepiecesUserId: string, platformId: string): Promise<void> {
    try {
      // Update the Activepieces user record to include the Supabase ID as externalId
      await userService.update({
        id: activepiecesUserId,
        platformId,
        externalId: supabaseUserId
      })
    } catch (error) {
      system.globalLogger().error('Failed to create user mapping:', error)
      throw new ActivepiecesError({
        code: ErrorCode.AUTHENTICATION,
        params: {
          message: 'Failed to create user mapping'
        }
      })
    }
  },

  async findActivepiecesUserBySupabaseId(supabaseUserId: string, platformId: string): Promise<User | null> {
    try {
      // Try to find user by externalId (Supabase ID)
      const user = await userService.getBySupabaseId({
        supabaseUserId,
        platformId
      })
      
      return user
    } catch (error) {
      system.globalLogger().error('Error finding user by Supabase ID:', error)
      return null
    }
  },

  async switchPlatformContext(supabaseUserId: string, platformId: string): Promise<boolean> {
    try {
      const { data, error } = await supabase.rpc('switch_platform_context', { 
        platform_uuid: platformId 
      })
      
      if (error) {
        system.globalLogger().error('Failed to switch platform context:', error)
        return false
      }

      return data === true
    } catch (error) {
      system.globalLogger().error('Switch platform context error:', error)
      return false
    }
  },

  async switchProjectContext(supabaseUserId: string, projectId: string): Promise<boolean> {
    try {
      const { data, error } = await supabase.rpc('switch_project_context', { 
        project_uuid: projectId 
      })
      
      if (error) {
        system.globalLogger().error('Failed to switch project context:', error)
        return false
      }

      return data === true
    } catch (error) {
      system.globalLogger().error('Switch project context error:', error)
      return false
    }
  },

  async getUserContext(supabaseUserId: string) {
    try {
      const { data, error } = await supabase.rpc('get_user_context', { user_uuid: supabaseUserId })
      
      if (error) {
        system.globalLogger().error('Failed to get user context:', error)
        return null
      }

      return data?.[0] || null
    } catch (error) {
      system.globalLogger().error('Get user context error:', error)
      return null
    }
  },

  async extractUserIdFromPrincipal(principal: Principal): Promise<string> {
    if (principal.type === PrincipalType.USER) {
      return principal.id
    }
    // For non-user principals, get project owner
    const project = await projectService.getOneOrThrow(principal.projectId)
    return project.ownerId
  }
}

type GetProjectAndTokenParams = {
  userId: string
  platformId: string
  projectId: string | null
  supabaseUserId?: string
}