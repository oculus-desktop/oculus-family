/* A fingerprint of a policy, so that a change made from another computer is refused when the policy it was based on
 * is no longer the one in force. Dictionaries and lists come back from AccountsService in no particular order, so
 * they are sorted first. */
namespace Family {
    using OculusLink;

    public string revision (Variant value) {
        return Checksum.compute_for_string (ChecksumType.SHA256, canonical (value));
    }

    private string canonical (Variant value) {
        if (value.is_of_type (VariantType.VARIANT)) {
            return "<" + canonical (value.get_variant ()) + ">";
        }
        if (!value.is_container ()) {
            return value.print (false);
        }
        var parts = new GenericArray<string> ();
        for (size_t i = 0; i < value.n_children (); i++) {
            parts.add (canonical (value.get_child_value (i)));
        }
        // Order matters in a tuple or a dictionary entry, not in the arrays these policies hold
        if (value.get_type ().is_array ()) {
            parts.sort (strcmp);
        }
        var text = new StringBuilder ("(");
        foreach (unowned var part in parts.data) {
            text.append (part).append_c (',');
        }
        return text.append_c (')').str;
    }
}
