import net.sf.saxon.lib.FeatureKeys;
import net.sf.saxon.s9api.Processor;
public class P3 {
  void f(Processor proc) {
    proc.setConfigurationProperty(FeatureKeys.ALLOW_EXTERNAL_FUNCTIONS, false);
  }
}
