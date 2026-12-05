import java.security.MessageDigest;
import java.sql.Statement;

public class Vulnerable {
    void run(Statement st, String id) throws Exception {
        st.executeQuery("SELECT * FROM users WHERE id = " + id);
        MessageDigest md = MessageDigest.getInstance("MD5");
        Runtime.getRuntime().exec("ping " + id);
    }
}
