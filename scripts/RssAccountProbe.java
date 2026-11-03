import net.datamancy.platform.*;
import java.net.URI;
import java.nio.file.*;
import java.security.*;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;
import java.util.*;

/** Real publisher transport preflight; never calls the review-bypassing test seam. */
public class RssAccountProbe {
    public static void main(String[] args) throws Exception {
        Path tokens=Path.of(args[0]),ca=Path.of(args[1]);URI origin=URI.create("https://social:8443");
        List<ReviewedFeed> feeds=RssPacks.INSTANCE.load();String first=feeds.getFirst().getFeed().getAccount();
        String token=MastodonRssSender.Companion.privateToken(tokens.resolve(first+".token"));
        boolean denied=false;
        try {new JdkRssHttp().request("GET",origin.resolve("/api/v1/accounts/verify_credentials"),Map.of("Authorization","Bearer "+token),"");}
        catch(Exception e){if(!(e instanceof SSLHandshakeException))throw e;denied=true;}
        if(!denied)throw new IllegalStateException("Untrusted private CA accepted");
        KeyStore store=KeyStore.getInstance(KeyStore.getDefaultType());store.load(null,null);
        try(var input=Files.newInputStream(ca)){store.setCertificateEntry("fixture",CertificateFactory.getInstance("X.509").generateCertificate(input));}
        TrustManagerFactory trust=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());trust.init(store);
        SSLContext context=SSLContext.getInstance("TLS");context.init(null,trust.getTrustManagers(),null);SSLContext.setDefault(context);
        JdkRssHttp http=new JdkRssHttp();int[] requests={0};
        MastodonRssSender sender=new MastodonRssSender(origin,a->MastodonRssSender.Companion.privateToken(tokens.resolve(a+".token")),(method,uri,headers,body)->{
            requests[0]++;if(!method.equals("GET")||!uri.getHost().equals("social"))throw new IllegalStateException("Unexpected effect");
            return http.request(method,uri,headers,body);
        });
        Set<String> ids=new HashSet<>();for(ReviewedFeed f:feeds)ids.add(sender.verifyAccount(f.getFeed().getAccount()));
        if(ids.size()!=47||requests[0]!=47||RssPacks.INSTANCE.reviewedForPublication())throw new IllegalStateException("Unreviewed identity preflight failed");
        boolean gated=false;
        try{ReviewedFeed f=feeds.getFirst();sender.send(new DraftPost(f.getPack(),f.getFeed().getId(),first,"fixture","unused","Must never publish"));}
        catch(IllegalArgumentException e){if(!"RSS publication review pending".equals(e.getMessage()))throw e;gated=true;}
        if(!gated||requests[0]!=47)throw new IllegalStateException("Publication gate changed");
        int result=MainKt.runCommand(new String[]{"rss","verify-accounts",origin.toString(),tokens.toString()},s->kotlin.Unit.INSTANCE,s->kotlin.Unit.INSTANCE);
        if(result!=0)throw new IllegalStateException("Read-only CLI failed");
        System.out.println("{\"passed\":true,\"nativePublisherTransportAccounts\":47,\"untrustedCaDenied\":true,\"reviewGateBlockedBeforeHttp\":true,\"readOnlyCliVerified\":true,\"postsCreated\":0}");
    }
}
