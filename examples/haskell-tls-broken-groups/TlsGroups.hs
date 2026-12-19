module TlsGroups (configureGroups) where

import qualified Network.TLS as TLS

-- A pre-PQC hardening of the group lists: classical groups only.
--
-- A TLS 1.3 server picks its group from supportedGroupsTLS13; setting
-- supportedGroups alone leaves the TLS 1.3 defaults, hybrid included.
configureGroups :: TLS.ServerParams -> TLS.ServerParams
configureGroups params =
  params
    { TLS.serverSupported =
        (TLS.serverSupported params)
          { TLS.supportedGroups = [TLS.X25519, TLS.P256]
          , TLS.supportedGroupsTLS13 = [[TLS.X25519, TLS.P256]]
          }
    }
