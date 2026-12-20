module TlsGroups (configureGroups) where

import qualified Network.TLS as TLS

-- Keep the tls package's default groups.
configureGroups :: TLS.ServerParams -> TLS.ServerParams
configureGroups = id
