<script>
  const params = new URLSearchParams(window.location.search);
  const comment = params.get("comment") ?? "";
</script>

<article class="comment">
  {@html comment}
</article>
