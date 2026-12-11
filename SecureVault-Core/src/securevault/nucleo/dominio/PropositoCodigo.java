package securevault.nucleo.dominio;

/** Uso al que se limita un código de verificación enviado por correo. */
public enum PropositoCodigo {
    ACCESO("Tu código de acceso a SecureVault",
            "Usa este código para terminar de iniciar sesión en SecureVault."),
    DECISION("Tu código para decidir una orden en SecureVault",
            "Usa este código para confirmar la aprobación o el rechazo de una orden en SecureVault.");

    private final String asunto;
    private final String explicacion;

    PropositoCodigo(String asunto, String explicacion) {
        this.asunto = asunto;
        this.explicacion = explicacion;
    }

    public String getAsunto() {
        return asunto;
    }

    public String getExplicacion() {
        return explicacion;
    }
}
