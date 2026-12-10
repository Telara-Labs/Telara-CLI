package capture

// RawGitPushUncovered names a push the local proxy never sees. A catalog
// action or a later intercept is what can govern it. Phase 1 does not.
const RawGitPushUncovered = "a raw git push that the proxy cannot see is not covered"
