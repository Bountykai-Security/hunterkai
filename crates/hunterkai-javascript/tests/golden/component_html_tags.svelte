<script>
  export let html = "";
  let preview = "";
  function update(next) {
    preview = next;
  }
</script>

<section on:click={() => update(html)}>
  {#if preview}
    {@html preview}
  {:else}
    {html}
  {/if}
</section>
{@html `<hr>${html}`}
