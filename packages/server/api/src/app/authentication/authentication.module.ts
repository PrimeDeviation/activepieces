import { FastifyPluginAsyncTypebox } from '@fastify/type-provider-typebox'
import { system } from '../helper/system/system'
import { authenticationController } from './authentication.controller'
import { hybridAuthenticationController } from './hybrid-authentication.controller'

export const authenticationModule: FastifyPluginAsyncTypebox = async (app) => {
    // Use hybrid authentication controller if Supabase auth is enabled
    const useSupabaseAuth = system.get('USE_SUPABASE_AUTH') === 'true'
    
    const controller = useSupabaseAuth 
        ? hybridAuthenticationController 
        : authenticationController
    
    await app.register(controller, {
        prefix: '/v1/authentication',
    })
}
