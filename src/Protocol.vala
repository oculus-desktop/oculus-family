/* What this service adds to the shared link code: where it listens and what it says it is. */
namespace Family {
    using OculusLink;

    public const uint16 PORT = 47632;
    public const int PROTOCOL_VERSION = 2;

    public string hello (bool relay) {
        var builder = new Json.Builder ();
        builder.begin_object ();
        builder.set_member_name ("service").add_string_value ("oculus-family");
        builder.set_member_name ("version").add_int_value (PROTOCOL_VERSION);
        builder.set_member_name ("relay").add_boolean_value (relay);
        builder.end_object ();
        return to_json (builder.get_root ());
    }
}
