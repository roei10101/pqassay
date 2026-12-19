// A Java SSH client on JSch (the maintained fork, com.github.mwiede:jsch):
// connect, verify the host key, log in with a key and run one command, as a
// deploy tool or CI job would.
//
// JSch 0.2.25 and later list mlkem768x25519-sha256 first, but JSch drops a
// key exchange at runtime when nothing implements it: ML-KEM comes from the
// JDK on Java 24 and later (JEP 496) or from Bouncy Castle if it is on the
// class path. On Java 21 without Bouncy Castle the hybrid is dropped without
// any error and the client offers only classical key exchanges.
import com.jcraft.jsch.ChannelExec;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;

public final class Client {
    public static void main(String[] args) {
        try {
            System.exit(run());
        } catch (Exception e) {
            System.err.println("ssh failed: " + e);
            System.exit(1);
        }
    }

    private static int run() throws Exception {
        JSch jsch = new JSch();
        jsch.setKnownHosts(System.getenv("PQASSAY_KNOWN_HOSTS"));
        jsch.addIdentity(System.getenv("PQASSAY_SSH_KEY"));
        Session session = jsch.getSession(System.getenv("PQASSAY_SSH_USER"),
                System.getenv("PQASSAY_HOST"), Integer.parseInt(System.getenv("PQASSAY_PORT")));
        session.setConfig("StrictHostKeyChecking", "yes");
        session.connect(10_000);
        try {
            System.err.println("connected: key exchange " + session.getConfig("kex"));
            ChannelExec channel = (ChannelExec) session.openChannel("exec");
            channel.setCommand("true");
            channel.connect(10_000);
            while (!channel.isClosed()) {
                Thread.sleep(20);
            }
            return channel.getExitStatus() == 0 ? 0 : 1;
        } finally {
            session.disconnect();
        }
    }
}
