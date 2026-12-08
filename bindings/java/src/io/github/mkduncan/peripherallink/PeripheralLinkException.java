package io.github.mkduncan.peripherallink;

public final class PeripheralLinkException extends RuntimeException {
    private final int statusCode;
    public PeripheralLinkException(int statusCode, String message) {
        super("PeripheralLink error (" + statusCode + "): " + message);
        this.statusCode = statusCode;
    }
    public int getStatusCode() { return statusCode; }
}
