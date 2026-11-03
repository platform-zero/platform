import net.datamancy.platform.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

/** Actual restored checksum/state reader and worker gates, with zero external fetches or sends. */
public class RssRecoveryProbe {
    public static void main(String[] args)throws Exception{
        Path recovered=Path.of(args[0]),scratch=Path.of(args[1]);
        RssStateStore store=new RssStateStore(recovered);RssStoreDocument before=store.read();
        byte[] bytes=Files.readAllBytes(recovered.resolve("rss-state.json"));
        boolean resetDenied=false;try{store.initializeFresh();}catch(IllegalArgumentException e){resetDenied=true;}
        if(!resetDenied)throw new IllegalStateException("Reinstall reset accepted");
        int[] fetches={0},sends={0};
        RssWorker worker=new RssWorker(store,feed->{fetches[0]++;throw new IllegalStateException("Restore fetched a feed");},draft->{sends[0]++;throw new IllegalStateException("Restore sent a post");},()->1L);
        RssPollSummary restored=worker.poll(PollGate.RESTORING);
        if(restored.getFeeds()!=0||fetches[0]!=0||sends[0]!=0||!store.read().equals(before))throw new IllegalStateException("Restore gate changed state");
        FeedCheckpoint checkpoint=before.getPublisher().getCheckpoints().stream().filter(c->!c.getSeen().isEmpty()).findFirst().orElseThrow();
        ReviewedFeed selected=RssPacks.INSTANCE.load().stream().filter(f->f.getFeed().getId().equals(checkpoint.getFeedId())).findFirst().orElseThrow();
        String existing=checkpoint.getSeen().iterator().next();
        if(!store.checkpoint(selected,List.of(new FeedItem(existing,"Synthetic duplicate validation","https://example.invalid/duplicate")),PollGate.STAGING,1L).isEmpty())throw new IllegalStateException("Duplicate became eligible");
        if(!Arrays.equals(bytes,Files.readAllBytes(recovered.resolve("rss-state.json")))||!before.equals(store.read()))throw new IllegalStateException("Recovered checkpoint changed");
        Files.createDirectory(scratch,PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        RssStateStore fresh=new RssStateStore(scratch);fresh.initializeFresh();
        RssWorker firstPoll=new RssWorker(fresh,feed->List.of(new FeedItem("synthetic-first-poll","Synthetic baseline","https://example.invalid/fixture")),draft->{sends[0]++;throw new IllegalStateException("First poll sent a post");},()->1L);
        RssPollSummary initial=firstPoll.poll(PollGate.STAGING);RssStoreDocument baseline=fresh.read();
        RssPollSummary repeated=firstPoll.poll(PollGate.STAGING);
        if(initial.getFeeds()!=47||initial.getConfirmed()!=0||repeated.getConfirmed()!=0||sends[0]!=0||!baseline.equals(fresh.read()))throw new IllegalStateException("First-poll silence or deduplication failed");
        System.out.println("{\"passed\":true,\"restoredCheckpoints\":"+before.getPublisher().getCheckpoints().size()+",\"restoredPending\":"+before.getPending().size()+",\"restoreFetches\":0,\"posts\":0,\"reinstallResetDenied\":true,\"restoredDeduplicationVerified\":true,\"separateFreshStoreFirstPollSilent\":true}");
    }
}
