const security = require('../security/security');
const policyManager = require('../policy/policy-manager');

function isShieldedByIp(clientIp) {
    const entry = security.getAllowlistEntry(clientIp);
    if (!entry || !entry.mac) return false;
    return policyManager.isPrivacyShielded(entry.mac);
}

module.exports = {
    isShieldedByIp
};
