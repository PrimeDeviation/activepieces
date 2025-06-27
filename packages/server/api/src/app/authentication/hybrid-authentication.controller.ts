import { ApplicationEventName } from '@activepieces/ee-shared'
import { AppSystemProp, networkUtils } from '@activepieces/server-shared'
import {
    ALL_PRINCIPAL_TYPES,
    assertNotNullOrUndefined,
    SignInRequest,
    SignUpRequest,
    SwitchPlatformRequest,
    SwitchProjectRequest,
    UserIdentityProvider,
} from '@activepieces/shared'
import { RateLimitOptions } from '@fastify/rate-limit'
import { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import { eventsHooks } from '../helper/application-events'
import { system } from '../helper/system/system'
import { platformUtils } from '../platform/platform.utils'
import { userService } from '../user/user-service'
import { authenticationService } from './authentication.service'
import { supabaseAuthService } from './supabase-auth.service'

// Feature flag to switch between JWT and Supabase auth
const USE_SUPABASE_AUTH = system.get('USE_SUPABASE_AUTH') === 'true'

export const hybridAuthenticationController: FastifyPluginAsyncTypebox = async (
    app,
) => {
    app.post('/sign-up', SignUpRequestOptions, async (request) => {
        const platformId = await platformUtils.getPlatformIdForRequest(request)
        
        let signUpResponse
        
        if (USE_SUPABASE_AUTH) {
            // Use Supabase Auth
            signUpResponse = await supabaseAuthService(request.log).signUp({
                ...request.body,
                provider: UserIdentityProvider.EMAIL,
                platformId: platformId ?? null,
            })
        } else {
            // Use existing JWT auth
            signUpResponse = await authenticationService(request.log).signUp({
                ...request.body,
                provider: UserIdentityProvider.EMAIL,
                platformId: platformId ?? null,
            })
        }

        eventsHooks.get(request.log).sendUserEvent({
            platformId: signUpResponse.platformId!,
            userId: signUpResponse.id,
            projectId: signUpResponse.projectId,
            ip: networkUtils.extractClientRealIp(request, system.get(AppSystemProp.CLIENT_REAL_IP_HEADER)),
        }, {
            action: ApplicationEventName.USER_SIGNED_UP,
            data: {
                source: 'credentials',
            },
        })

        return signUpResponse
    })

    app.post('/sign-in', SignInRequestOptions, async (request) => {
        const predefinedPlatformId = await platformUtils.getPlatformIdForRequest(request)
        
        let response
        
        if (USE_SUPABASE_AUTH) {
            // Use Supabase Auth
            response = await supabaseAuthService(request.log).signInWithPassword({
                email: request.body.email,
                password: request.body.password,
                predefinedPlatformId,
            })
        } else {
            // Use existing JWT auth
            response = await authenticationService(request.log).signInWithPassword({
                email: request.body.email,
                password: request.body.password,
                predefinedPlatformId,
            })
        }

        const responsePlatformId = response.platformId
        assertNotNullOrUndefined(responsePlatformId, 'Platform ID is required')
        
        eventsHooks.get(request.log).sendUserEvent({
            platformId: responsePlatformId,
            userId: response.id,
            projectId: response.projectId,
            ip: networkUtils.extractClientRealIp(request, system.get(AppSystemProp.CLIENT_REAL_IP_HEADER)),
        }, {
            action: ApplicationEventName.USER_SIGNED_IN,
            data: {},
        })

        return response
    })

    app.post('/switch-platform', SwitchPlatformRequestOptions, async (request) => {
        const user = await userService.getOneOrFail({ id: request.principal.id })
        
        if (USE_SUPABASE_AUTH) {
            // For Supabase, we need to use the supabaseUserId from the principal
            const supabaseUserId = (request.principal as any).supabaseUserId
            if (!supabaseUserId) {
                throw new Error('Supabase user ID not found in principal')
            }
            
            // Switch context in Supabase
            const supabaseAuth = supabaseAuthService(request.log)
            const success = await supabaseAuth.switchPlatformContext(supabaseUserId, request.body.platformId)
            
            if (!success) {
                throw new Error('Failed to switch platform context')
            }
            
            // Return new auth response
            return await supabaseAuth.getUserAuthResponse(supabaseUserId, request.body.platformId)
        } else {
            // Use existing JWT auth
            return authenticationService(request.log).switchPlatform({
                identityId: user.identityId,
                platformId: request.body.platformId,
            })
        }
    })

    app.post('/switch-project', SwitchProjectRequestOptions, async (request) => {
        const user = await userService.getOneOrFail({ id: request.principal.id })
        
        if (USE_SUPABASE_AUTH) {
            // For Supabase, we need to use the supabaseUserId from the principal
            const supabaseUserId = (request.principal as any).supabaseUserId
            if (!supabaseUserId) {
                throw new Error('Supabase user ID not found in principal')
            }
            
            // Switch context in Supabase
            const supabaseAuth = supabaseAuthService(request.log)
            const success = await supabaseAuth.switchProjectContext(supabaseUserId, request.body.projectId)
            
            if (!success) {
                throw new Error('Failed to switch project context')
            }
            
            // Get project's platform ID
            const context = await supabaseAuth.getUserContext(supabaseUserId)
            const platformId = context?.current_platform_id || request.principal.platform.id
            
            // Return new auth response
            return await supabaseAuth.getUserAuthResponse(supabaseUserId, platformId)
        } else {
            // Use existing JWT auth
            return authenticationService(request.log).switchProject({
                identityId: user.identityId,
                projectId: request.body.projectId,
                currentPlatformId: request.principal.platform.id,
            })
        }
    })

    // New endpoint to migrate existing users to Supabase
    app.post('/migrate-to-supabase', {
        config: {
            allowedPrincipals: ALL_PRINCIPAL_TYPES,
            rateLimit: rateLimitOptions,
        },
    }, async (request) => {
        if (!USE_SUPABASE_AUTH) {
            throw new Error('Supabase auth is not enabled')
        }

        const user = await userService.getOneOrFail({ id: request.principal.id })
        // TODO: Implement user migration logic
        // This would involve creating a Supabase user for an existing JWT user
        
        return { success: true, message: 'User migration not yet implemented' }
    })
}

const rateLimitOptions: RateLimitOptions = {
    max: Number.parseInt(
        system.getOrThrow(AppSystemProp.API_RATE_LIMIT_AUTHN_MAX),
        10,
    ),
    timeWindow: system.getOrThrow(AppSystemProp.API_RATE_LIMIT_AUTHN_WINDOW),
}

const SwitchProjectRequestOptions = {
    config: {
        allowedPrincipals: ALL_PRINCIPAL_TYPES,
        rateLimit: rateLimitOptions,
    },
    schema: {
        body: SwitchProjectRequest,
    },
}

const SwitchPlatformRequestOptions = {
    config: {
        allowedPrincipals: ALL_PRINCIPAL_TYPES,
        rateLimit: rateLimitOptions,
    },
    schema: {
        body: SwitchPlatformRequest,
    },
}

const SignUpRequestOptions = {
    config: {
        allowedPrincipals: ALL_PRINCIPAL_TYPES,
        rateLimit: rateLimitOptions,
    },
    schema: {
        body: SignUpRequest,
    },
}

const SignInRequestOptions = {
    config: {
        allowedPrincipals: ALL_PRINCIPAL_TYPES,
        rateLimit: rateLimitOptions,
    },
    schema: {
        body: SignInRequest,
    },
}