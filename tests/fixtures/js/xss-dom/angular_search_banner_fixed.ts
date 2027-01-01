import { Component, OnInit } from "@angular/core";
import { ActivatedRoute } from "@angular/router";
import { DomSanitizer, SafeHtml } from "@angular/platform-browser";

@Component({
  selector: "app-search-banner",
  template: `<p class="banner"><span [innerHTML]="prefix"></span><b>{{ term }}</b></p>`,
})
export class SearchBannerComponent implements OnInit {
  prefix: SafeHtml = "";
  term = "";

  constructor(private readonly route: ActivatedRoute, private readonly sanitizer: DomSanitizer) {}

  ngOnInit(): void {
    this.term = (this.route.snapshot.queryParams.q ?? "").trim();
    this.prefix = this.sanitizer.bypassSecurityTrustHtml("Results for&nbsp;");
  }
}
