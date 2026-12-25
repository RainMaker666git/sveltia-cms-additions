// The Worker’s entry point. The service comes from the `@sveltia/cms-additions` package; `approval.js` adds our own rule
// that editors submit and admins publish.
import additions, { AdditionsDurableObject } from '@sveltia/cms-additions/cloudflare';

import { withApproval } from './approval.js';

export { AdditionsDurableObject };
export default withApproval(additions);
