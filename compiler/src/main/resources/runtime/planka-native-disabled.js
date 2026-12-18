'use strict';
// Platform Zero private-site extension: the stock password endpoint is not an
// entrance on a generated SSO stack, including Sails virtual requests.
module.exports = {exits:{nativeDisabled:{responseType:'forbidden'}},fn(){throw 'nativeDisabled';}};
