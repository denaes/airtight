import net.sf.saxon.lib.FeatureKeys;
import net.sf.saxon.s9api.Processor;
public class C {
  void f(Processor proc) {
    proc.setConfigurationProperty(FeatureKeys.ALLOW_EXTERNAL_FUNCTIONS, true);
  }
}
