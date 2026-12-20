-- A Haskell HTTPS service on the pure-Haskell `tls` package (the TLS layer
-- of warp-tls, http-client-tls and the Haskell QUIC stack).
--
-- `tls` implements its own key exchange; OpenSSL is not involved. Its default
-- groups put X25519MLKEM768 first from tls 2.5.2 (and 2.4.18 on the 2.4
-- line); earlier 2.x releases with ML-KEM (2.3.1 to 2.5.1) offer it only when
-- configured. TlsGroups.hs is where a service narrows the list.
module Main (main) where

import Control.Concurrent (forkIO)
import Control.Exception (SomeException, try)
import Control.Monad (forever, void)
import qualified Data.ByteString.Lazy.Char8 as L
import Network.Socket
import qualified Network.TLS as TLS
import System.IO (hPutStrLn, stderr)
import TlsGroups (configureGroups)

main :: IO ()
main = do
  cred <- TLS.credentialLoadX509 "/app/cert.pem" "/app/key.pem"
  credential <- either (fail . ("cannot load certificate: " ++)) pure cred
  let params =
        configureGroups
          TLS.defaultParamsServer
            { TLS.serverShared =
                (TLS.serverShared TLS.defaultParamsServer)
                  { TLS.sharedCredentials = TLS.Credentials [credential]
                  }
            }
  addr : _ <- getAddrInfo (Just defaultHints {addrFlags = [AI_PASSIVE], addrSocketType = Stream}) Nothing (Just "8443")
  sock <- socket (addrFamily addr) Stream defaultProtocol
  setSocketOption sock ReuseAddr 1
  bind sock (addrAddress addr)
  listen sock 64
  hPutStrLn stderr "listening on 8443"
  forever $ do
    (conn, _) <- accept sock
    void . forkIO $ serve params conn

serve :: TLS.ServerParams -> Socket -> IO ()
serve params conn = do
  result <- try $ do
    ctx <- TLS.contextNew conn params
    TLS.handshake ctx
    _ <- TLS.recvData ctx
    TLS.sendData ctx (L.pack "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
    TLS.bye ctx
  case result of
    Left err -> hPutStrLn stderr ("connection failed: " ++ show (err :: SomeException))
    Right () -> pure ()
  close conn
