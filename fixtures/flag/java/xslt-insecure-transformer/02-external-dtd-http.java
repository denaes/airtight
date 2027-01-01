import javax.xml.XMLConstants;
import javax.xml.transform.TransformerFactory;
public class B {
  void f() {
    TransformerFactory tf = TransformerFactory.newInstance();
    tf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "http,https");
  }
}
