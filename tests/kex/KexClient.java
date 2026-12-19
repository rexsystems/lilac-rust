// A minimal Minecraft 26.4 client for Lilac's integration tests. It performs the
// X25519 login key exchange the way the vanilla client does (mirrors the client
// side of BungeeCord's SessionKeyExchangeTest), independently of Lilac's Rust code.
//
// Usage: java KexClient.java <port> <protocol> <name>
// Prints "HASH <session hash>" and "OK" when it reached the game.

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;

public class KexClient {
    static final long[] HKDF_SALT = {3195254534265565831L, 8302438179253405948L, 6794457759077931664L};

    static InputStream in;
    static OutputStream out;

    public static void main(String[] args) throws Exception {
        int port = Integer.parseInt(args[0]);
        int protocol = Integer.parseInt(args[1]);
        String name = args[2];
        Socket s = new Socket("127.0.0.1", port);
        in = new BufferedInputStream(s.getInputStream());
        out = s.getOutputStream();

        ByteArrayOutputStream b = new ByteArrayOutputStream();
        writeVarInt(b, protocol); writeString(b, "localhost"); b.write(port >> 8); b.write(port); writeVarInt(b, 2);
        send(0, b.toByteArray());
        b = new ByteArrayOutputStream();
        writeString(b, name); b.write(new byte[16]);
        send(0, b.toByteArray());

        DataInputStream p = packet(1, "encryption request");
        long salt = p.readLong();
        String serverId = readString(p);
        byte[] serverKeyBytes = new byte[readVarInt(p)]; p.readFully(serverKeyBytes);
        boolean authenticate = p.readBoolean();

        KeyPairGenerator gen = KeyPairGenerator.getInstance("XDH");
        gen.initialize(NamedParameterSpec.X25519);
        KeyPair client = gen.generateKeyPair();
        PublicKey serverKey = KeyFactory.getInstance("XDH").generatePublic(new X509EncodedKeySpec(serverKeyBytes));
        KeyAgreement ka = KeyAgreement.getInstance("XDH");
        ka.init(client.getPrivate(), NamedParameterSpec.X25519);
        ka.doPhase(serverKey, true);
        ByteArrayOutputStream saltBytes = new ByteArrayOutputStream();
        DataOutputStream sd = new DataOutputStream(saltBytes);
        sd.writeLong(salt);
        for (long l : HKDF_SALT) sd.writeLong(l);
        byte[] prk = hmac(saltBytes.toByteArray(), ka.generateSecret());

        String params = "a=" + serverId + ";b=" + name;
        byte[] aToB = expand(prk, "a_to_b;" + params + ";protocol=" + protocol, 16);
        byte[] bToA = expand(prk, "b_to_a;" + params + ";protocol=" + protocol, 16);
        byte[] authKey = expand(prk, "authenticate;" + params, 32);
        byte[] verifyKey = expand(prk, "verify;" + params, 32);

        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(verifyKey, "HmacSHA256"));
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        DataOutputStream hd = new DataOutputStream(head);
        hd.writeInt(protocol); hd.write('+'); hd.writeLong(salt); hd.write('+'); hd.write(authenticate ? 1 : 2); hd.write('+');
        mac.update(head.toByteArray());
        mac.update((serverId + "+").getBytes(StandardCharsets.UTF_8));
        mac.update(serverKey.getEncoded());
        mac.update((byte) '+');
        mac.update((name + "+").getBytes(StandardCharsets.UTF_8));
        mac.update(client.getPublic().getEncoded());
        byte[] signature = mac.doFinal();

        mac.init(new SecretKeySpec(authKey, "HmacSHA256"));
        mac.update(serverKey.getEncoded());
        mac.update((byte) '+');
        mac.update(client.getPublic().getEncoded());
        System.out.println("HASH " + base32Hex(Arrays.copyOf(mac.doFinal(), 25)));
        System.out.flush();

        Random ivRandom = new Random(Arrays.hashCode(signature));
        byte[] ivServerToClient = new byte[16]; ivRandom.nextBytes(ivServerToClient);
        byte[] ivClientToServer = new byte[16]; ivRandom.nextBytes(ivClientToServer);

        b = new ByteArrayOutputStream();
        byte[] pub = client.getPublic().getEncoded();
        writeVarInt(b, pub.length); b.write(pub); b.write(signature);
        send(1, b.toByteArray());

        p = packet(6, "apply options");
        if (p.readByte() != 1) throw new IllegalStateException("expected the encryption option");
        send(5, new byte[0]); // options applied, our last plain packet

        Cipher dec = Cipher.getInstance("AES/CFB8/NoPadding");
        dec.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aToB, "AES"), new IvParameterSpec(ivServerToClient));
        Cipher enc = Cipher.getInstance("AES/CFB8/NoPadding");
        enc.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(bToA, "AES"), new IvParameterSpec(ivClientToServer));
        in = new CipherInputStream(in, dec);
        out = new CipherOutputStream(out, enc);

        packet(2, "login success");
        send(3, new byte[0]); // login acknowledged
        packet(3, "finish configuration");
        send(3, new byte[0]);
        packet(-1, "join game");
        System.out.println("OK");
        s.close();
    }

    static DataInputStream packet(int want, String what) throws IOException {
        int len = readVarInt(in);
        byte[] data = new byte[len];
        new DataInputStream(in).readFully(data);
        DataInputStream d = new DataInputStream(new ByteArrayInputStream(data));
        int id = readVarInt(d);
        if (id == 0 && want != 0 && want != -1) throw new IllegalStateException("kicked while waiting for " + what + ": " + readString(d));
        if (want >= 0 && id != want) throw new IllegalStateException("expected " + what + " (" + want + "), got " + id);
        return d;
    }

    static void send(int id, byte[] body) throws IOException {
        ByteArrayOutputStream p = new ByteArrayOutputStream();
        writeVarInt(p, id); p.write(body);
        ByteArrayOutputStream f = new ByteArrayOutputStream();
        writeVarInt(f, p.size()); p.writeTo(f);
        out.write(f.toByteArray());
        out.flush();
    }

    static byte[] hmac(byte[] key, byte[] data) throws Exception {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        return m.doFinal(data);
    }

    static byte[] expand(byte[] prk, String info, int len) throws Exception {
        byte[] i = info.getBytes(StandardCharsets.UTF_8);
        byte[] withOne = Arrays.copyOf(i, i.length + 1);
        withOne[i.length] = 1;
        return Arrays.copyOf(hmac(prk, withOne), len);
    }

    static String base32Hex(byte[] data) {
        char[] alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV".toCharArray();
        StringBuilder sb = new StringBuilder();
        long buffer = 0; int bits = 0;
        for (byte x : data) {
            buffer = (buffer << 8) | (x & 0xFF); bits += 8;
            while (bits >= 5) { bits -= 5; sb.append(alphabet[(int) (buffer >> bits) & 0x1F]); }
        }
        return sb.toString();
    }

    static int readVarInt(InputStream s) throws IOException {
        int v = 0;
        for (int i = 0; i < 5; i++) {
            int b = s.read();
            if (b < 0) throw new EOFException();
            v |= (b & 0x7F) << (7 * i);
            if ((b & 0x80) == 0) return v;
        }
        throw new IOException("varint too long");
    }

    static void writeVarInt(OutputStream o, int v) throws IOException {
        while ((v & ~0x7F) != 0) { o.write((v & 0x7F) | 0x80); v >>>= 7; }
        o.write(v);
    }

    static String readString(InputStream s) throws IOException {
        byte[] b = new byte[readVarInt(s)];
        new DataInputStream(s).readFully(b);
        return new String(b, StandardCharsets.UTF_8);
    }

    static void writeString(OutputStream o, String str) throws IOException {
        byte[] b = str.getBytes(StandardCharsets.UTF_8);
        writeVarInt(o, b.length); o.write(b);
    }
}
