import { discoverOAuthMetadata } from '@modelcontextprotocol/sdk/client/auth.js';
export const load = (u) => discoverOAuthMetadata(u);
