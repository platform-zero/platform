'use strict'
// Serving/recovery must never open the destructive first-install wizard.
module.exports = () => { throw new Error('Wiki.js original database settings required') }
