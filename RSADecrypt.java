import java.io.DataInputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

public class RSADecrypt {

    // Load Public Key
    public static PublicKey loadPublicKey(String filename)
            throws Exception {

        String keyString = Files.readString(Paths.get(filename));

        byte[] keyBytes = Base64.getDecoder().decode(keyString);

        X509EncodedKeySpec keySpec =
                new X509EncodedKeySpec(keyBytes);

        return KeyFactory.getInstance("RSA")
                .generatePublic(keySpec);
    }

    // Load Private Key
    public static PrivateKey loadPrivateKey(String filename)
            throws Exception {

        String keyString = Files.readString(Paths.get(filename));

        byte[] keyBytes = Base64.getDecoder().decode(keyString);

        PKCS8EncodedKeySpec keySpec =
                new PKCS8EncodedKeySpec(keyBytes);

        return KeyFactory.getInstance("RSA")
                .generatePrivate(keySpec);
    }

    // Decrypt message
    public static String decrypt(byte[] encryptedData,
                                 PrivateKey privateKey)
            throws Exception {

        Cipher cipher =
                Cipher.getInstance("RSA/ECB/OAEPPadding");

        OAEPParameterSpec params = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );

        cipher.init(Cipher.DECRYPT_MODE, privateKey, params);

        byte[] decryptedData = cipher.doFinal(encryptedData);

        return new String(
                decryptedData,
                StandardCharsets.UTF_8
        );
    }

    // Verify Digital Signature
    public static boolean verify(String message,
                                 byte[] digitalSignature,
                                 PublicKey publicKey)
            throws Exception {

        Signature signature =
                Signature.getInstance("SHA256withRSA");

        signature.initVerify(publicKey);

        signature.update(message.getBytes(StandardCharsets.UTF_8));

        return signature.verify(digitalSignature);
    }

    public static void main(String[] args) {

        int port = 5000;

        try {

            // Load keys
            PrivateKey receiverPrivateKey =
                    loadPrivateKey("keys/receiver_private.key");

            PublicKey senderPublicKey =
                    loadPublicKey("keys/sender_public.key");

            System.out.println("Receiver Private Key loaded!");
            System.out.println("Sender Public Key loaded!");

            // Start Server
            ServerSocket serverSocket = new ServerSocket(port);

            System.out.println("\nReceiver Server started!");
            System.out.println("Waiting for Sender on port " + port + "...");

            Socket socket = serverSocket.accept();

            System.out.println("\nSender connected successfully!");

            DataInputStream input =
                    new DataInputStream(socket.getInputStream());

            // Receive encrypted message
            int encryptedLength = input.readInt();

            if (encryptedLength <= 0 || encryptedLength > 4096) {
                throw new IllegalArgumentException(
                        "Invalid encrypted data length"
                );
            }

            byte[] encryptedData = new byte[encryptedLength];

            input.readFully(encryptedData);

            // Receive digital signature
            int signatureLength = input.readInt();

            if (signatureLength <= 0 || signatureLength > 4096) {
                throw new IllegalArgumentException(
                        "Invalid signature length"
                );
            }

            byte[] digitalSignature = new byte[signatureLength];

            input.readFully(digitalSignature);

            System.out.println("\nEncrypted message received!");
            System.out.println("Digital Signature received!");

            // Step 1: Decrypt message
            String plaintext = decrypt(
                    encryptedData,
                    receiverPrivateKey
            );

            System.out.println("\nDecrypted Plaintext:");
            System.out.println(plaintext);

            // Step 2: Verify sender identity
            boolean verified = verify(
                    plaintext,
                    digitalSignature,
                    senderPublicKey
            );

            System.out.println("\nAuthentication Result:");

            if (verified) {

                System.out.println("Sender Authentication: SUCCESS");
                System.out.println("Message Integrity: VERIFIED");

            } else {

                System.out.println("Sender Authentication: FAILED");
                System.out.println("Message Integrity: INVALID");

            }

            socket.close();
            serverSocket.close();

        } catch (Exception e) {

            System.out.println("Receiver Error: " + e.getMessage());

            e.printStackTrace();
        }
    }
}