import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Base64;

public class RSAGenKey {

    // Generate RSA key pair
    public static KeyPair generateRSAKeyPair() throws Exception {

        KeyPairGenerator generator =
                KeyPairGenerator.getInstance("RSA");

        generator.initialize(2048);

        return generator.generateKeyPair();
    }

    // Save keys into files
    public static void saveKeys(
            String name,
            KeyPair keyPair) throws Exception {

        PublicKey publicKey = keyPair.getPublic();
        PrivateKey privateKey = keyPair.getPrivate();

        // Convert keys to Base64
        String publicKeyString = Base64.getEncoder()
                .encodeToString(publicKey.getEncoded());

        String privateKeyString = Base64.getEncoder()
                .encodeToString(privateKey.getEncoded());

        // Save public and private keys
        Files.write(
                Paths.get("keys/" + name + "_public.key"),
                publicKeyString.getBytes()
        );

        Files.write(
                Paths.get("keys/" + name + "_private.key"),
                privateKeyString.getBytes()
        );

        System.out.println(name + " keys generated successfully!");
    }

    public static void main(String[] args) {

        try {

            // Create keys directory
            Files.createDirectories(Paths.get("keys"));

            // Generate Sender keys
            KeyPair senderKeys = generateRSAKeyPair();

            saveKeys("sender", senderKeys);

            // Generate Receiver keys
            KeyPair receiverKeys = generateRSAKeyPair();

            saveKeys("receiver", receiverKeys);

            System.out.println("\nAll RSA keys generated successfully!");

        } catch (Exception e) {

            System.out.println("Error generating keys: " + e.getMessage());

        }
    }
}