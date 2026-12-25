import java.io.DataOutputStream;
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

public class RSAEncrypt {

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

    // Create Digital Signature
    public static byte[] sign(String message, PrivateKey privateKey)
            throws Exception {

        Signature signature =
                Signature.getInstance("SHA256withRSA");

        signature.initSign(privateKey);

        signature.update(message.getBytes(StandardCharsets.UTF_8));

        return signature.sign();
    }

    // Encrypt message using Receiver Public Key
    public static byte[] encrypt(String message, PublicKey publicKey)
            throws Exception {

        Cipher cipher =
                Cipher.getInstance("RSA/ECB/OAEPPadding");

        OAEPParameterSpec params = new OAEPParameterSpec(
                "SHA-256",
                "MGF1",
                MGF1ParameterSpec.SHA256,
                PSource.PSpecified.DEFAULT
        );

        cipher.init(Cipher.ENCRYPT_MODE, publicKey, params);

        return cipher.doFinal(
                message.getBytes(StandardCharsets.UTF_8)
        );
    }

    public static void main(String[] args) {

        String plaintext = "YUSEFGAWEE";

        String host = "localhost";
        int port = 5000;

        try {

            System.out.println("Original Plaintext:");
            System.out.println(plaintext);

            // Load keys
            PrivateKey senderPrivateKey =
                    loadPrivateKey("keys/sender_private.key");

            PublicKey receiverPublicKey =
                    loadPublicKey("keys/receiver_public.key");

            System.out.println("\nSender Private Key loaded!");
            System.out.println("Receiver Public Key loaded!");

            // Step 1: Create Digital Signature
            byte[] digitalSignature =
                    sign(plaintext, senderPrivateKey);

            System.out.println("\nDigital Signature created!");

            // Step 2: Encrypt message
            byte[] encryptedData =
                    encrypt(plaintext, receiverPublicKey);

            System.out.println("\nEncrypted Ciphertext:");

            System.out.println(
                    Base64.getEncoder()
                    .encodeToString(encryptedData)
            );

            // Connect to Receiver
            Socket socket = new Socket(host, port);

            DataOutputStream output =
                    new DataOutputStream(socket.getOutputStream());

            // Send encrypted message
            output.writeInt(encryptedData.length);
            output.write(encryptedData);

            // Send digital signature
            output.writeInt(digitalSignature.length);
            output.write(digitalSignature);

            output.flush();

            System.out.println("\nEncrypted message and signature sent!");

            socket.close();

        } catch (Exception e) {

            System.out.println("Sender Error: " + e.getMessage());

            e.printStackTrace();
        }
    }
}